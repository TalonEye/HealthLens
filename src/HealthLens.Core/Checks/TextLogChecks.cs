using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using HealthLens.Core.Util;

namespace HealthLens.Core.Checks;

/// <summary>Shared helpers for reading plain-text log files. Files are always opened read-only and shared.</summary>
internal static class TextLog
{
    public static readonly string Win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);

    /// <summary>
    /// Returns the lines in the last <paramref name="maxBytes"/> of a text file. Handles UTF-8/ANSI and UTF-16 logs
    /// (Windows writes both). Throws UnauthorizedAccessException when the file needs admin rights.
    /// </summary>
    public static List<string> TailLines(string path, long maxBytes)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        var bom = new byte[3];
        int n = fs.Read(bom, 0, 3);
        Encoding enc;
        int bomLen = 0;
        if (n >= 2 && bom[0] == 0xFF && bom[1] == 0xFE) { enc = Encoding.Unicode; bomLen = 2; }
        else if (n >= 2 && bom[0] == 0xFE && bom[1] == 0xFF) { enc = Encoding.BigEndianUnicode; bomLen = 2; }
        else { enc = Encoding.UTF8; if (n == 3 && bom[0] == 0xEF && bom[1] == 0xBB && bom[2] == 0xBF) bomLen = 3; }

        long start = bomLen;
        bool partial = false;
        if (fs.Length - bomLen > maxBytes)
        {
            start = fs.Length - maxBytes;
            if (enc is UnicodeEncoding) start &= ~1L; // keep UTF-16 code units aligned
            partial = true;
        }
        fs.Seek(start, SeekOrigin.Begin);
        using var sr = new StreamReader(fs, enc, detectEncodingFromByteOrderMarks: false);
        var lines = new List<string>();
        if (partial) sr.ReadLine(); // first line is probably cut in half
        string? line;
        while ((line = sr.ReadLine()) is not null) lines.Add(line);
        return lines;
    }

    public static string Clip(string s, int max = 220)
    {
        s = Regex.Replace(s.Trim(), @"\s{2,}", "  ");
        return s.Length > max ? s[..max] + "…" : s;
    }

    public static Finding NeedsAdmin(string what, string path) => new()
    {
        Severity = Severity.Info, Category = Categories.Scanner,
        Title = $"Couldn't read {what}",
        Detail = $"'{path}' can only be read with administrator rights.",
        Recommendation = "Click 'Restart as administrator' for a complete scan.",
        Source = path,
    };

    /// <summary>Lines in the standard Windows servicing format: "2026-01-02 10:00:00, Error   DISM   text".</summary>
    public static readonly Regex WindowsLine = new(
        @"^(?<t>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}),\s+(?<lvl>Error|Warning|Info)\s+(?<comp>\S+)\s+(?<msg>.*)$",
        RegexOptions.Compiled);

    public static readonly Regex HResult = new(@"\b0x(?<hr>[89Cc][0-9A-Fa-f]{7})\b", RegexOptions.Compiled);

    public static DateTime? ParseWindowsTime(string s) =>
        DateTime.TryParseExact(s, "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out var t) ? t : null;
}

/// <summary>Plain-English meanings for error codes that show up in update and servicing logs.</summary>
internal static class HResults
{
    private static readonly Dictionary<uint, string> Known = new()
    {
        [0x80070070] = "the disk is full",
        [0x80073D02] = "the app was open, so it couldn't be updated",
        [0x80070643] = "a generic installer failure (often a .NET or recovery-partition update)",
        [0x800F0922] = "the recovery/System Reserved partition is too small, or a VPN blocked the update",
        [0x800F081F] = "source files are missing from the Windows component store",
        [0x800F0831] = "an earlier update the installer needs is missing from the component store",
        [0x8007000D] = "the update data is corrupt",
        [0x80070002] = "a file it needed wasn't found",
        [0x80070003] = "a folder it needed wasn't found",
        [0x80070005] = "access was denied",
        [0x80070490] = "a component wasn't found (often a damaged component store)",
        [0x800705B4] = "the operation timed out",
        [0x80070422] = "a service it needs is disabled",
        [0x8024402C] = "the update server couldn't be reached",
        [0x80072EE7] = "the server name couldn't be resolved (no internet or a DNS problem)",
        [0x80072EFD] = "it couldn't connect to the update server",
        [0x80072F8F] = "a secure connection failed (often a wrong system clock)",
        [0x80240034] = "the download failed",
        [0x8024200D] = "the update has to be downloaded again",
        [0x80246007] = "the update wasn't downloaded",
        [0x800F0988] = "the component store needs cleaning up",
        [0xC1900101] = "a driver made the upgrade fail and roll back",
        [0xC1900208] = "an incompatible app blocked the upgrade",
        [0xC1900107] = "a previous upgrade attempt is waiting for a restart to clean up",
        [0x00000002] = "a file wasn't found",
        [0x00000005] = "access was denied",
        [0xE0000247] = "the driver package is invalid or unsigned",
        [0xE000022F] = "the driver doesn't match this device or Windows version",
        [0xE0000203] = "no matching driver was found",
    };

    /// <summary>Codes whose presence suggests Windows' own files are damaged.</summary>
    public static readonly HashSet<uint> Corruption = new() { 0x800F081F, 0x800F0831, 0x8007000D, 0x80070490, 0x800F0988 };

    public static uint? Parse(string s)
    {
        s = s.Trim();
        if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase)) s = s[2..];
        return uint.TryParse(s, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out var v) ? v : null;
    }

    public static string Describe(uint v) => Known.TryGetValue(v, out var m) ? $"0x{v:X8} ({m})" : $"0x{v:X8}";
    public static string Describe(string s) => Parse(s) is { } v ? Describe(v) : s;
}

/// <summary>
/// Reads the driver install log (C:\Windows\INF\setupapi.dev.log) and reports driver installs that failed recently.
/// </summary>
public sealed class DriverInstallLogCheck : IDiagnosticCheck
{
    public string Name => "Driver install log";
    public string Category => Categories.Devices;

    private static readonly Regex Exit = new(@"FAILURE\((?<code>0x[0-9A-Fa-f]+)\)", RegexOptions.Compiled);

    private sealed record Failure(string Title, DateTime When, string Code, string? FirstError);

    public IEnumerable<Finding> Run(ScanContext ctx, CancellationToken ct)
    {
        var path = Path.Combine(TextLog.Win, @"INF\setupapi.dev.log");
        if (!File.Exists(path)) return Array.Empty<Finding>();
        List<string> lines;
        try { lines = TextLog.TailLines(path, 16 * 1024 * 1024); }
        catch (UnauthorizedAccessException) { return new[] { TextLog.NeedsAdmin("the driver install log", path) }; }
        catch (IOException) { return Array.Empty<Finding>(); }
        ctx.ScannedFiles.Add(path);

        var failures = new List<Failure>();
        string? title = null, firstErr = null;
        DateTime? start = null;
        foreach (var line in lines)
        {
            if (line.StartsWith(">>>  [", StringComparison.Ordinal))
            {
                title = line[6..].TrimEnd().TrimEnd(']');
                start = null; firstErr = null;
            }
            else if (line.StartsWith(">>>  Section start ", StringComparison.Ordinal))
            {
                if (DateTime.TryParseExact(line[19..].Trim(), "yyyy/MM/dd HH:mm:ss.fff", CultureInfo.InvariantCulture, DateTimeStyles.AssumeLocal, out var t))
                    start = t;
            }
            else if (firstErr is null && line.StartsWith('!'))
            {
                firstErr = line.TrimStart('!', ' ');
            }
            else if (line.StartsWith("<<<  [Exit status: FAILURE", StringComparison.Ordinal) && title is not null && start >= ctx.Since)
            {
                var m = Exit.Match(line);
                failures.Add(new Failure(title, start.Value, m.Success ? m.Groups["code"].Value : "?", firstErr));
            }
        }

        if (failures.Count == 0)
            return new[]
            {
                new Finding
                {
                    Severity = Severity.Good, Category = Categories.Devices,
                    Title = "No failed driver installs",
                    Detail = $"The driver install log (setupapi.dev.log) shows no failed installs in the last {ctx.LookBack.TotalDays:0} days.",
                    Source = path,
                },
            };

        var findings = new List<Finding>();
        var device = failures.Where(f => f.Title.StartsWith("Device Install", StringComparison.OrdinalIgnoreCase)).ToList();
        var other = failures.Except(device).ToList();

        if (device.Count > 0)
            findings.Add(Build(device, path, Severity.Warning,
                $"{Fmt.Plural(device.GroupBy(f => Friendly(f.Title)).Count(), "device")} failed to install a driver",
                "Windows tried to install drivers for these devices and failed, so they may not work properly.",
                "Check Device Manager for these devices and install the driver from the manufacturer's website (for built-in parts, your motherboard or laptop maker)."));
        if (other.Count > 0)
            findings.Add(Build(other, path, Severity.Info,
                $"{Fmt.Plural(other.Count, "driver package operation")} failed",
                "Some driver package operations (copying, updating or verifying driver packages) failed. These are often harmless, " +
                "but repeated failures for the same package can mean a driver or app installer is broken.",
                "If a listed app or device misbehaves, reinstall it. A 'Verify Driver Store Integrity' failure means a driver package on disk is damaged; reinstalling that driver usually fixes it."));
        return findings;
    }

    private static Finding Build(List<Failure> items, string path, Severity sev, string title, string detail, string rec)
    {
        var f = new Finding
        {
            Severity = sev, Category = Categories.Devices, Title = title,
            Detail = detail + $" Most recent: {Fmt.Ago(items.Max(i => i.When))}.",
            Recommendation = rec, Source = path,
        };
        foreach (var g in items.GroupBy(i => Friendly(i.Title)).OrderByDescending(g => g.Max(i => i.When)).Take(8))
        {
            var last = g.OrderByDescending(i => i.When).First();
            var err = last.FirstError is null ? "" : "  — " + TextLog.Clip(last.FirstError, 140);
            f.Evidence.Add($"{g.Count(),3}×  {last.When:yyyy-MM-dd HH:mm}  {TextLog.Clip(g.Key, 120)}  {HResults.Describe(last.Code)}{err}");
        }
        return f;
    }

    /// <summary>Shortens "SetupCopyOEMInf - C:\long\path\foo.inf" style titles to something readable.</summary>
    private static string Friendly(string title)
    {
        var dash = title.IndexOf(" - ", StringComparison.Ordinal);
        if (dash < 0) return title;
        var op = title[..dash];
        var arg = title[(dash + 3)..].Trim();
        if (arg.Contains('\\') && arg.EndsWith(".inf", StringComparison.OrdinalIgnoreCase)) arg = Path.GetFileName(arg);
        return $"{op}: {arg}";
    }
}

/// <summary>
/// Reads Windows Update's plain-text history (C:\Windows\SoftwareDistribution\ReportingEvents.log) and reports updates
/// that failed and haven't installed successfully since. (Windows Update's .etl traces can't be decoded without
/// Microsoft's private format files, so this is the readable source.)
/// </summary>
public sealed class UpdateHistoryLogCheck : IDiagnosticCheck
{
    public string Name => "Windows Update history log";
    public string Category => Categories.Updates;

    private static readonly Regex Time = new(@"^(?<t>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}):\d+(?<off>[+-]\d{4})?$", RegexOptions.Compiled);
    private static readonly Regex UpdateTitle = new(@"following update(?: with error \S+?)?:\s*(?<title>.+?)\.?$", RegexOptions.Compiled);

    public IEnumerable<Finding> Run(ScanContext ctx, CancellationToken ct)
    {
        var path = Path.Combine(TextLog.Win, @"SoftwareDistribution\ReportingEvents.log");
        if (!File.Exists(path)) return Array.Empty<Finding>();
        List<string> lines;
        try { lines = TextLog.TailLines(path, 16 * 1024 * 1024); }
        catch (UnauthorizedAccessException) { return new[] { TextLog.NeedsAdmin("the Windows Update history log", path) }; }
        catch (IOException) { return Array.Empty<Finding>(); }
        ctx.ScannedFiles.Add(path);

        var lastSuccess = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        var failures = new List<(string Title, DateTime When, string Code, string Stage)>();
        foreach (var line in lines)
        {
            var f = line.Split('\t');
            if (f.Length < 12) continue;
            var tm = Time.Match(f[1].Trim());
            if (!tm.Success || !DateTime.TryParseExact(tm.Groups["t"].Value, "yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out var t)) continue;
            var when = t;
            if (tm.Groups["off"].Success)
            {
                var off = tm.Groups["off"].Value;
                var span = new TimeSpan(int.Parse(off.Substring(1, 2)), int.Parse(off.Substring(3, 2)), 0);
                when = new DateTimeOffset(t, off[0] == '-' ? -span : span).LocalDateTime;
            }
            var tt = UpdateTitle.Match(f[11].Trim());
            if (!tt.Success) continue;
            var title = tt.Groups["title"].Value.Trim();
            var status = f[9].Trim();
            if (status.Equals("Success", StringComparison.OrdinalIgnoreCase) && f[3].Contains("SUCCEEDED", StringComparison.OrdinalIgnoreCase))
            {
                if (!lastSuccess.TryGetValue(title, out var prev) || when > prev) lastSuccess[title] = when;
            }
            else if (status.Equals("Failure", StringComparison.OrdinalIgnoreCase))
            {
                failures.Add((title, when, f[7].Trim(), f[10].Trim()));
            }
        }

        // Keep failures from the scan window that haven't been followed by a successful install of the same update.
        var open = failures
            .Where(x => x.When >= ctx.Since)
            .GroupBy(x => x.Title, StringComparer.OrdinalIgnoreCase)
            .Where(g => !lastSuccess.TryGetValue(g.Key, out var ok) || ok < g.Max(x => x.When))
            .OrderByDescending(g => g.Count())
            .ToList();
        const string EventLogTitle = "A Windows Update failed to install"; // the event-log finding this replaces
        if (open.Count == 0)
        {
            var retried = failures.Count(x => x.When >= ctx.Since);
            return retried == 0
                ? Array.Empty<Finding>()
                : new[]
                {
                    new Finding
                    {
                        Severity = Severity.Good, Category = Categories.Updates,
                        Title = "Updates that failed recently have since installed",
                        Detail = $"Windows Update logged {Fmt.Plural(retried, "failed attempt")} in the last {ctx.LookBack.TotalDays:0} days, but every one of those updates installed successfully later.",
                        Source = path, Supersedes = EventLogTitle,
                    },
                };
        }

        var codes = open.SelectMany(g => g).Select(x => HResults.Parse(x.Code)).Where(c => c.HasValue).Select(c => c!.Value).ToHashSet();
        var advice = new List<string>();
        if (codes.Contains(0x80070070)) advice.Add("free up space on the system drive");
        if (codes.Contains(0x80073D02)) advice.Add("close the listed app (or restart) and check for updates again");
        if (codes.Overlaps(HResults.Corruption)) advice.Add("repair Windows' files by running 'DISM /Online /Cleanup-Image /RestoreHealth' then 'sfc /scannow' in Terminal (Admin)");
        if (codes.Contains(0x80072EE7) || codes.Contains(0x8024402C) || codes.Contains(0x80072EFD)) advice.Add("check the internet connection, VPN and proxy");
        advice.Add("run Settings › System › Troubleshoot › Other troubleshooters › Windows Update");

        var f2 = new Finding
        {
            Severity = Severity.Warning, Category = Categories.Updates,
            Title = $"{Fmt.Plural(open.Count, "update")} failed to install and hasn't succeeded since",
            Detail = $"Windows Update's history log records {Fmt.Plural(open.Sum(g => g.Count()), "failed attempt")} in the last {ctx.LookBack.TotalDays:0} days " +
                     "for updates that still haven't installed.",
            Recommendation = "To fix: " + string.Join("; ", advice) + ".",
            Source = path,
            Supersedes = EventLogTitle,
        };
        foreach (var g in open.Take(8))
        {
            var last = g.OrderByDescending(x => x.When).First();
            f2.Evidence.Add($"{g.Count(),3}×  {last.When:yyyy-MM-dd HH:mm}  {TextLog.Clip(g.Key, 110)}  {HResults.Describe(last.Code)}  ({last.Stage})");
        }
        return new[] { f2 };
    }
}

/// <summary>
/// Reads Windows servicing logs: DISM (C:\Windows\Logs\DISM\dism.log) and the setup/upgrade error logs (Panther).
/// </summary>
public sealed class ServicingLogsCheck : IDiagnosticCheck
{
    public string Name => "Windows servicing & setup logs";
    public string Category => Categories.Updates;

    public IEnumerable<Finding> Run(ScanContext ctx, CancellationToken ct)
    {
        var findings = new List<Finding>();

        // ---- DISM ----
        var dism = Path.Combine(TextLog.Win, @"Logs\DISM\dism.log");
        if (File.Exists(dism))
        {
            try
            {
                var errors = ParseErrors(TextLog.TailLines(dism, 16 * 1024 * 1024), ctx.Since);
                ctx.ScannedFiles.Add(dism);
                if (errors.Count > 0)
                {
                    var byCode = errors.GroupBy(e => e.Code ?? 0u).OrderByDescending(g => g.Count()).ToList();
                    var corrupt = byCode.Any(g => HResults.Corruption.Contains(g.Key));
                    var full = byCode.Any(g => g.Key == 0x80070070);
                    var f = new Finding
                    {
                        Severity = corrupt ? Severity.Warning : Severity.Info, Category = Categories.Updates,
                        Title = corrupt ? "Windows servicing (DISM) reported damaged system components" : $"Windows servicing (DISM) logged {Fmt.Plural(errors.Count, "error")}",
                        Detail = "DISM is the tool Windows uses to install updates and features. " +
                                 (corrupt ? "Its log contains error codes that usually mean the component store is damaged. "
                                          : full ? "Several errors say the disk was full while it was working. "
                                                 : "Isolated DISM errors are common and often harmless. ") +
                                 $"Most recent: {Fmt.Ago(errors.Max(e => e.When))}.",
                        Recommendation = corrupt
                            ? "Run 'DISM /Online /Cleanup-Image /RestoreHealth' then 'sfc /scannow' in Terminal (Admin). HealthLens never runs these for you."
                            : full ? "Free up space on the system drive, then retry the update or feature install."
                                   : "Only worth acting on if Windows updates or optional features are failing to install.",
                        Source = dism,
                    };
                    foreach (var g in byCode.Take(6))
                    {
                        var last = g.OrderByDescending(e => e.When).First();
                        var code = g.Key == 0 ? "(no code)" : HResults.Describe(g.Key);
                        f.Evidence.Add($"{g.Count(),4}×  {code}  e.g. {last.When:yyyy-MM-dd HH:mm} {TextLog.Clip(last.Text, 150)}");
                    }
                    findings.Add(f);
                }
            }
            catch (UnauthorizedAccessException) { findings.Add(TextLog.NeedsAdmin("the DISM servicing log", dism)); }
            catch (IOException) { }
        }

        // ---- Setup / upgrade logs (Panther) ----
        var upgradeWindow = DateTime.Now - TimeSpan.FromDays(Math.Max(30, ctx.LookBack.TotalDays));
        var root = Path.GetPathRoot(TextLog.Win) ?? @"C:\";
        foreach (var p in new[]
                 {
                     Path.Combine(root, @"$WINDOWS.~BT\Sources\Panther\setuperr.log"),
                     Path.Combine(TextLog.Win, @"Panther\setuperr.log"),
                     Path.Combine(TextLog.Win, @"Panther\UnattendGC\setuperr.log"),
                 })
        {
            try
            {
                var fi = new FileInfo(p);
                if (!fi.Exists || fi.Length == 0 || fi.LastWriteTime < upgradeWindow) continue;
                var errors = ParseErrors(TextLog.TailLines(p, 4 * 1024 * 1024), upgradeWindow);
                ctx.ScannedFiles.Add(p);
                if (errors.Count == 0) continue;
                var codes = errors.Where(e => e.Code.HasValue).Select(e => e.Code!.Value).Distinct().ToList();
                var f = new Finding
                {
                    Severity = Severity.Warning, Category = Categories.Updates,
                    Title = "A Windows upgrade or setup run reported errors",
                    Detail = $"The Windows setup error log ({fi.Name}) was written {Fmt.Ago(fi.LastWriteTime)} and contains {Fmt.Plural(errors.Count, "error")}. " +
                             "This usually means a feature update (version upgrade) failed or was rolled back.",
                    Recommendation = codes.Any(c => c is 0xC1900101) ? "A driver blocked the upgrade: update GPU, storage and network drivers, unplug unneeded USB devices, then try again."
                                   : codes.Any(c => c is 0xC1900208) ? "Uninstall the incompatible app named in the setup logs, then try again."
                                   : "Search the first error code below, or try the upgrade again with the Windows Installation Assistant.",
                    Source = p,
                };
                foreach (var c in codes.Take(4)) f.Evidence.Add("Code: " + HResults.Describe(c));
                foreach (var e in errors.TakeLast(5)) f.Evidence.Add($"{e.When:yyyy-MM-dd HH:mm}  {TextLog.Clip(e.Text, 170)}");
                findings.Add(f);
                break; // one upgrade finding is enough
            }
            catch (UnauthorizedAccessException) { findings.Add(TextLog.NeedsAdmin("the Windows setup error log", p)); }
            catch (IOException) { }
        }

        return findings;
    }

    private sealed record LogError(DateTime When, string Text, uint? Code);

    private static List<LogError> ParseErrors(List<string> lines, DateTime since)
    {
        var list = new List<LogError>();
        foreach (var line in lines)
        {
            var m = TextLog.WindowsLine.Match(line);
            if (!m.Success || m.Groups["lvl"].Value != "Error") continue;
            if (TextLog.ParseWindowsTime(m.Groups["t"].Value) is not { } t || t < since) continue;
            var msg = m.Groups["msg"].Value;
            uint? code = null;
            foreach (Match h in TextLog.HResult.Matches(msg))
                if (HResults.Parse(h.Groups["hr"].Value) is { } v && v >= 0x80000000) { code = v; break; }
            list.Add(new LogError(t, $"{m.Groups["comp"].Value}  {msg}", code));
        }
        return list;
    }
}
