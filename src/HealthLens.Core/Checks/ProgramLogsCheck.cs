using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.Enumeration;
using System.Text.RegularExpressions;
using HealthLens.Core.Util;

namespace HealthLens.Core.Checks;

/// <summary>
/// Scans log files that programs and Windows components write to disk (ProgramData, AppData, C:\Windows\Logs, ...).
/// These have no standard format, so it counts error / fatal / crash lines per program and reports the programs whose
/// logs are full of them. Only reads the tail of each file and works within a time budget.
/// </summary>
public sealed class ProgramLogsCheck : IDiagnosticCheck
{
    public string Name => "Program log files";
    public string Category => Categories.AppLogs;

    private static readonly TimeSpan EnumerateBudget = TimeSpan.FromSeconds(40);
    private static readonly TimeSpan TotalBudget = TimeSpan.FromSeconds(90);
    private const int MaxFiles = 4000;
    private const long TailBytes = 512 * 1024;

    /// <summary>Folders that hold caches, packages or data already covered elsewhere: never useful, often huge.</summary>
    private static readonly HashSet<string> SkipDirs = new(StringComparer.OrdinalIgnoreCase)
    {
        "node_modules", ".git", "Cache", "Cache_Data", "Code Cache", "GPUCache", "DawnCache", "DawnGraphiteCache", "DawnWebGPUCache",
        "GrShaderCache", "ShaderCache", "CacheStorage", "Service Worker", "IndexedDB", "INetCache", "INetCookies", "WebCache",
        "Temp", "tmp", "Package Cache", "site-packages", "npm-cache", "_cacache", "pip", "WER", "CBS", "DISM", "WindowsUpdate",
        "SoftwareDistribution", "Crashpad", "CrashDumps", "D3DSCache", "NV_Cache", "DXCache", "GLCache", "Installer", "WinSxS",
        "assembly", "History", "Extensions", "blob_storage", "Local Storage", "Session Storage", "databases", "File System",
        "Windows Defender", "Search", "AppRepository", "Containers",
    };

    /// <summary>First-level folders that are shared by many programs, so the second level names the program.</summary>
    private static readonly HashSet<string> Generic = new(StringComparer.OrdinalIgnoreCase)
    {
        "Microsoft", "Packages", "Programs", "Windows", "Google", "Mozilla", "Apple", "Adobe",
    };

    private static readonly RegexOptions Opt = RegexOptions.IgnoreCase | RegexOptions.Compiled | RegexOptions.CultureInvariant;
    // "(?!\s*=)" skips settings such as "panic=10" or "fatal=false" in config dumps.
    private static readonly Regex ErrorWord = new(@"\b(error|errors|exception|fatal|critical|crash|crashed|panic|unhandled|assert(?:ion)? failed)\b(?!\s*=)", Opt);
    private static readonly Regex SevereWord = new(@"\b(fatal|crash|crashed|panic|unhandled exception|access violation|stack overflow|out of memory|segmentation fault)\b(?!\s*=)", Opt);
    /// <summary>One-letter level tags such as "[I]" or "[W]".</summary>
    private static readonly Regex ShortLevel = new(@"\[(?<l>[TDIVWEF])\]", RegexOptions.Compiled);
    private static readonly Regex Benign = new(
        @"\b(0|no|zero|without|ignor(?:e|ed|ing))\s+(errors?|exceptions?|crash(?:es)?)\b" +
        @"|\b(errors?|exceptions?|crash(?:es)?)\s*[:=]\s*(0|none|false|null|\[\])\b" +
        @"|\b(error_?code|errorcode|hresult|hr|exit_?code)\s*[:=]\s*(0|0x0+|S_OK)\b" +
        @"|crash_?report|crashpad|critical_?section|on_?error|error_?report|\blevel\s*[:=]\s*error\b.*\bdisabled\b", Opt);
    /// <summary>The first log-level word on a line; lines tagged as warning/info/debug are not errors even if they mention one.</summary>
    private static readonly Regex LevelWord = new(@"\b(trace|debug|verbose|info|information|notice|warn|warning|error|err|fatal|critical|crit)\b", Opt);
    private static readonly Regex YmdDate = new(@"(?<y>20\d{2})[-/.](?<m>\d{1,2})[-/.](?<d>\d{1,2})(?!\d)", RegexOptions.Compiled);
    /// <summary>A JSON property line ("title": "...") — data the program stored, not something it logged.</summary>
    private static readonly Regex JsonProperty = new(@"^\s*""[^""]{1,80}""\s*:", RegexOptions.Compiled);
    private static readonly Regex MdyDate = new(@"\b(?<a>\d{1,2})/(?<b>\d{1,2})/(?<y>20\d{2})\b", RegexOptions.Compiled);
    private static readonly Regex PackageSuffix = new(@"_[a-z0-9]{13}$", RegexOptions.Compiled);

    private sealed record Root(string Path, string Label, bool IsWindows);

    private sealed class Stats
    {
        public int Errors, Severe;
        public readonly List<string> Samples = new();
    }

    public IEnumerable<Finding> Run(ScanContext ctx, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        var sinceUtc = ctx.Since.ToUniversalTime();
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var roots = new[]
        {
            new Root(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ProgramData", false),
            new Root(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "AppData\\Local", false),
            new Root(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "AppData\\Roaming", false),
            new Root(Path.Combine(profile, @"AppData\LocalLow"), "AppData\\LocalLow", false),
            new Root(Path.Combine(TextLog.Win, "Logs"), "Windows\\Logs", true),
            new Root(Path.Combine(TextLog.Win, @"System32\LogFiles"), "Windows\\LogFiles", true),
        }.Where(r => Directory.Exists(r.Path)).ToList();

        // ---- 1. Find recently written log files ----
        var files = new List<(Root Root, string Path)>();
        bool enumTruncated = false;
        foreach (var root in roots)
        {
            var opts = new System.IO.EnumerationOptions
            {
                RecurseSubdirectories = true, IgnoreInaccessible = true, MaxRecursionDepth = 8,
                AttributesToSkip = FileAttributes.ReparsePoint | FileAttributes.Offline,
            };
            var found = new FileSystemEnumerable<string>(root.Path, (ref FileSystemEntry e) => e.ToFullPath(), opts)
            {
                ShouldRecursePredicate = (ref FileSystemEntry e) => !SkipDirs.Contains(e.FileName.ToString()),
                ShouldIncludePredicate = (ref FileSystemEntry e) =>
                    !e.IsDirectory && e.Length > 0 && e.LastWriteTimeUtc.UtcDateTime >= sinceUtc && IsLogName(e.FileName, e.Directory),
            };
            try
            {
                foreach (var p in found)
                {
                    ct.ThrowIfCancellationRequested();
                    files.Add((root, p));
                    if (files.Count >= MaxFiles || sw.Elapsed > EnumerateBudget) { enumTruncated = true; break; }
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException) { }
            if (enumTruncated) break;
        }

        // ---- 2. Read the tail of each and count problem lines, grouped by program ----
        var byApp = new ConcurrentDictionary<string, ConcurrentDictionary<string, Stats>>(StringComparer.OrdinalIgnoreCase);
        int denied = 0, read = 0;
        bool readTruncated = false;
        Parallel.ForEach(files, new ParallelOptions { MaxDegreeOfParallelism = 4, CancellationToken = ct }, (item, state) =>
        {
            if (sw.Elapsed > TotalBudget) { readTruncated = true; state.Stop(); return; }
            List<string> lines;
            try { lines = TextLog.TailLines(item.Path, TailBytes); }
            catch (UnauthorizedAccessException) { Interlocked.Increment(ref denied); return; }
            catch (Exception) { return; }
            Interlocked.Increment(ref read);
            ctx.ScannedFiles.Add(item.Path);

            var s = new Stats();
            foreach (var raw in lines)
            {
                if (raw.Length == 0 || raw.Length > 8000) continue;
                if (!ErrorWord.IsMatch(raw) || Benign.IsMatch(raw) || JsonProperty.IsMatch(raw)) continue;
                var head = raw.Length > 80 ? raw[..80] : raw;
                var lvl = LevelWord.Match(head);
                if (lvl.Success && lvl.Value.ToLowerInvariant() is "trace" or "debug" or "verbose" or "info" or "information" or "notice" or "warn" or "warning")
                    continue; // tagged as a lower level; it only mentions an error
                var sl = ShortLevel.Match(head);
                if (sl.Success && sl.Groups["l"].Value is "T" or "D" or "I" or "V" or "W")
                    continue;
                if (LineDate(head) is { } when && when < ctx.Since.Date)
                    continue; // an old line in a recently touched file
                s.Errors++;
                bool severe = SevereWord.IsMatch(raw);
                if (severe) s.Severe++;
                // Keep the latest few distinct lines, preferring severe ones.
                var sample = TextLog.Clip(raw, 200);
                if (severe || s.Samples.Count < 3)
                {
                    s.Samples.Remove(sample);
                    s.Samples.Add(sample);
                    if (s.Samples.Count > 3) s.Samples.RemoveAt(0);
                }
            }
            if (s.Errors > 0)
                byApp.GetOrAdd(AppName(item.Root, item.Path), _ => new(StringComparer.OrdinalIgnoreCase))[item.Path] = s;
        });

        // ---- 3. Turn the noisiest programs into findings ----
        var findings = new List<Finding>();
        var apps = byApp.Select(kv => new
            {
                App = kv.Key,
                Files = kv.Value,
                Errors = kv.Value.Values.Sum(s => s.Errors),
                Severe = kv.Value.Values.Sum(s => s.Severe),
            })
            .Where(a => a.Severe >= 5 || a.Errors >= 50)
            .OrderByDescending(a => a.Severe * 5 + a.Errors)
            .ToList();

        foreach (var a in apps.Take(10))
        {
            var worst = a.Files.OrderByDescending(kv => kv.Value.Severe * 5 + kv.Value.Errors).ToList();
            var f = new Finding
            {
                Severity = a.Severe >= 25 ? Severity.Warning : Severity.Info,
                Category = Categories.AppLogs,
                Title = $"{a.App} logged {a.Errors:N0} error lines" + (a.Severe > 0 ? $" ({a.Severe:N0} fatal/crash)" : ""),
                Detail = $"Found in {Fmt.Plural(a.Files.Count, "log file")} written in the last {ctx.LookBack.TotalDays:0} days. " +
                         "Program logs are often noisy, so treat this as a lead: it matters most if this program (or the hardware it manages) has been misbehaving.",
                Recommendation = a.Severe >= 25
                    ? "This program is logging crashes or fatal errors. Update it to the latest version, or reinstall it if problems continue. The lines below show what it reports."
                    : "If this program has been misbehaving, update or reinstall it. The lines below show what it was complaining about.",
                Source = Path.GetDirectoryName(worst[0].Key),
            };
            foreach (var line in worst[0].Value.Samples) f.Evidence.Add(line);
            foreach (var (path, s) in worst.Take(4).Select(kv => (kv.Key, kv.Value)))
                f.Evidence.Add($"{s.Errors,6:N0} errors, {s.Severe:N0} fatal/crash  {path}");
            findings.Add(f);
        }

        // ---- Summary of what was covered ----
        var notes = new List<string>
        {
            $"Read {read:N0} of {files.Count:N0} log files changed in the last {ctx.LookBack.TotalDays:0} days, from {byApp.Count:N0} programs with errors.",
            "Locations: " + string.Join(", ", roots.Select(r => r.Label)) + ".",
        };
        if (denied > 0) notes.Add($"{denied:N0} files need administrator rights to read.");
        if (enumTruncated || readTruncated) notes.Add("The scan hit its time or file limit, so some logs were not read.");
        var summary = new Finding
        {
            Severity = apps.Count == 0 ? Severity.Good : Severity.Info,
            Category = Categories.AppLogs,
            Title = apps.Count == 0
                ? $"Program logs look quiet ({read:N0} files checked)"
                : $"{Fmt.Plural(apps.Count, "program")} {(apps.Count == 1 ? "has" : "have")} error-heavy logs ({read:N0} files checked)",
            Detail = string.Join(" ", notes),
            Recommendation = denied > 0 && !ctx.IsElevated ? "Use 'Restart as administrator' to include the protected logs." : null,
            Source = "ProgramData, AppData, C:\\Windows\\Logs",
        };
        foreach (var a in apps.Skip(10).Take(10))
            summary.Evidence.Add($"Also noisy: {a.App}  ({a.Errors:N0} error lines, {a.Severe:N0} fatal/crash)");
        findings.Add(summary);
        return findings;
    }

    /// <summary>Finds a date near the start of a line (yyyy-mm-dd, yyyy/mm/dd, or m/d/yyyy vs d/m/yyyy, taking the later reading).</summary>
    private static DateTime? LineDate(string head)
    {
        static DateTime? Make(int y, int m, int d) => m is >= 1 and <= 12 && d >= 1 && d <= DateTime.DaysInMonth(y, m) ? new DateTime(y, m, d) : null;
        var ymd = YmdDate.Match(head);
        if (ymd.Success)
            return Make(int.Parse(ymd.Groups["y"].Value), int.Parse(ymd.Groups["m"].Value), int.Parse(ymd.Groups["d"].Value));
        var mdy = MdyDate.Match(head);
        if (mdy.Success)
        {
            int y = int.Parse(mdy.Groups["y"].Value), a = int.Parse(mdy.Groups["a"].Value), b = int.Parse(mdy.Groups["b"].Value);
            var us = Make(y, a, b);
            var eu = Make(y, b, a);
            return us is null ? eu : eu is null ? us : (us > eu ? us : eu);
        }
        return null;
    }

    private static bool IsLogName(ReadOnlySpan<char> name, ReadOnlySpan<char> dir)
    {
        if (name.EndsWith(".log", StringComparison.OrdinalIgnoreCase)) return true;
        if (!name.EndsWith(".txt", StringComparison.OrdinalIgnoreCase)) return false;
        if (name.Contains("log", StringComparison.OrdinalIgnoreCase)) return true;
        var lastSep = dir.LastIndexOf('\\');
        var leaf = lastSep >= 0 ? dir[(lastSep + 1)..] : dir;
        return leaf.Contains("log", StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Derives a program name from where its log lives, e.g. "ProgramData\NVIDIA Corporation\..." → "NVIDIA Corporation".</summary>
    private static string AppName(Root root, string file)
    {
        var parts = Path.GetRelativePath(root.Path, file).Split(Path.DirectorySeparatorChar);
        string name;
        if (parts.Length <= 1) name = root.Label;
        else if (parts.Length > 2 && Generic.Contains(parts[0])) name = parts[1];
        else name = parts[0];
        name = PackageSuffix.Replace(name, "");
        return root.IsWindows ? $"Windows ({name})" : name;
    }
}
