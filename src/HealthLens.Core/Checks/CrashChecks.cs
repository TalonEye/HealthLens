using System.Text;
using HealthLens.Core.Knowledge;
using HealthLens.Core.Util;

namespace HealthLens.Core.Checks;

/// <summary>
/// Looks at crash artifacts on disk: blue-screen minidumps, live kernel reports (GPU/USB hangs),
/// Windows Error Reporting archives, and the component store (CBS) log.
/// </summary>
public sealed class CrashArtifactsCheck : IDiagnosticCheck
{
    public string Name => "Crash dumps & error reports";
    public string Category => Categories.Crashes;

    private static readonly string Win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);

    public IEnumerable<Finding> Run(ScanContext ctx, CancellationToken ct)
    {
        var findings = new List<Finding>();
        var window = TimeSpan.FromDays(Math.Max(30, ctx.LookBack.TotalDays));
        var since = DateTime.Now - window;

        // ---- Blue screen minidumps ----
        var miniDir = Path.Combine(Win, "Minidump");
        try
        {
            if (Directory.Exists(miniDir))
            {
                var dumps = new DirectoryInfo(miniDir).GetFiles("*.dmp")
                    .Where(f => f.LastWriteTime >= since).OrderByDescending(f => f.LastWriteTime).ToList();
                foreach (var d in dumps) ctx.ScannedFiles.Add(d.FullName);
                if (dumps.Count > 0)
                {
                    var codes = dumps.Select(d => (d, code: BugCheckCodes.ReadFromDump(d.FullName))).ToList();
                    var top = codes.Where(c => c.code.HasValue).GroupBy(c => c.code!.Value).OrderByDescending(g => g.Count()).FirstOrDefault();
                    var f = new Finding
                    {
                        Severity = Severity.Critical,
                        Category = Categories.Crashes,
                        Title = $"{Fmt.Plural(dumps.Count, "blue screen crash")} in the last {window.TotalDays:0} days",
                        Detail = $"Windows saved crash dumps from blue-screen crashes, most recently {Fmt.Ago(dumps[0].LastWriteTime)}." +
                                 (top is null ? "" : $" The most common stop code is {BugCheckCodes.Name(top.Key)}."),
                        Recommendation = (top is null ? null : BugCheckCodes.Hint(top.Key) + " ") +
                                         "For the exact driver at fault, open the dump files with WinDbg (free from Microsoft) or BlueScreenView.",
                        Source = miniDir,
                    };
                    foreach (var (d, code) in codes.Take(8))
                        f.Evidence.Add($"{d.LastWriteTime:yyyy-MM-dd HH:mm}  {d.Name}  {(code.HasValue ? BugCheckCodes.Describe(code.Value) : "(stop code unreadable)")}");
                    findings.Add(f);
                }
            }
        }
        catch (UnauthorizedAccessException)
        {
            findings.Add(NeedsAdmin("blue-screen crash dumps", miniDir));
        }

        var fullDump = Path.Combine(Win, "MEMORY.DMP");
        try
        {
            var fi = new FileInfo(fullDump);
            if (fi.Exists && fi.LastWriteTime >= since && !findings.Any(x => x.Title.Contains("blue screen")))
            {
                var code = BugCheckCodes.ReadFromDump(fullDump);
                findings.Add(new Finding
                {
                    Severity = Severity.Critical, Category = Categories.Crashes,
                    Title = "A full memory dump from a recent crash exists",
                    Detail = $"MEMORY.DMP was written {Fmt.Ago(fi.LastWriteTime)} ({Fmt.Bytes(fi.Length)}), which means the PC blue-screened." +
                             (code.HasValue ? $" Stop code: {BugCheckCodes.Describe(code.Value)}" : ""),
                    Recommendation = "Analyze it with WinDbg. You can delete it later to free space once you're done.",
                    Source = fullDump,
                });
            }
        }
        catch { }

        // ---- Live kernel reports (GPU hangs, USB/network driver watchdogs) ----
        var lkr = Path.Combine(Win, "LiveKernelReports");
        try
        {
            if (Directory.Exists(lkr))
            {
                var reports = new DirectoryInfo(lkr).GetFiles("*.dmp", SearchOption.AllDirectories)
                    .Where(f => f.LastWriteTime >= since).ToList();
                foreach (var r in reports) ctx.ScannedFiles.Add(r.FullName);
                // Reports sit either in a per-component subfolder (WATCHDOG\...) or in the root named "WATCHDOG-20260101-1200.dmp".
                static string Component(FileInfo r, string root) =>
                    string.Equals(r.DirectoryName?.TrimEnd('\\'), root.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase)
                        ? r.Name.Split('-', '_', '.')[0]
                        : r.Directory?.Name ?? "LiveKernelReports";
                foreach (var g in reports.GroupBy(r => Component(r, lkr), StringComparer.OrdinalIgnoreCase))
                {
                    var (what, advice) = g.Key.ToUpperInvariant() switch
                    {
                        "WATCHDOG" or "POW32KWATCHDOG" => ("the graphics/display driver hung", "Update or clean-install the GPU driver, remove GPU overclocks, and check GPU temperatures."),
                        "USBHUB3" or "USBXHCI" => ("a USB controller or device hung", "Try different USB ports, update chipset drivers, and unplug unpowered hubs."),
                        "NDIS" => ("a network adapter driver hung", "Update your network (Ethernet/Wi-Fi) driver."),
                        "PDCWATCHDOG" => ("a device didn't respond during sleep/resume", "Update chipset, GPU and network drivers."),
                        _ => ($"a kernel component ({g.Key}) hung", "Update the driver related to this component."),
                    };
                    var latest = g.Max(x => x.LastWriteTime);
                    var size = g.Sum(x => x.Length);
                    var big = size >= 1L * 1024 * 1024 * 1024;
                    var f = new Finding
                    {
                        Severity = g.Count() >= 3 ? Severity.Warning : Severity.Info,
                        Category = g.Key.Contains("WATCHDOG", StringComparison.OrdinalIgnoreCase) ? Categories.Graphics : Categories.Devices,
                        Title = $"Windows recovered from a hang {Fmt.Plural(g.Count(), "time")} ({g.Key})",
                        Detail = $"Windows detected that {what} and recovered without a blue screen. Most recent: {Fmt.Ago(latest)}." +
                                 (big ? $" These dump files take up {Fmt.Bytes(size)}." : ""),
                        Recommendation = advice + (big ? $" Once you've dealt with the cause, you can delete the dump files in {lkr} to get that space back." : ""),
                        Source = lkr,
                    };
                    foreach (var r in g.OrderByDescending(x => x.LastWriteTime).Take(5))
                        f.Evidence.Add($"{r.LastWriteTime:yyyy-MM-dd HH:mm}  {r.Name}  ({Fmt.Bytes(r.Length)})");
                    findings.Add(f);
                }
            }
        }
        catch (UnauthorizedAccessException)
        {
            findings.Add(NeedsAdmin("live kernel reports (GPU/USB hang dumps)", lkr));
        }

        // ---- Windows Error Reporting archives (kernel-level reports only; app crashes come from the event log) ----
        var werRoots = new[]
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"Microsoft\Windows\WER"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), @"Microsoft\Windows\WER"),
        };
        var werEntries = new List<(string Type, string App, DateTime Time)>();
        foreach (var root in werRoots)
            foreach (var sub in new[] { "ReportArchive", "ReportQueue" })
            {
                var dir = Path.Combine(root, sub);
                try
                {
                    if (!Directory.Exists(dir)) continue;
                    foreach (var d in new DirectoryInfo(dir).GetDirectories())
                    {
                        if (d.LastWriteTime < since) continue;
                        var parts = d.Name.Split('_');
                        werEntries.Add((parts[0], parts.Length > 1 ? parts[1] : "", d.LastWriteTime));
                        ctx.ScannedFiles.Add(d.FullName);
                    }
                }
                catch { }
            }
        var kernelTypes = werEntries.Where(e => e.Type is "Kernel" or "LiveKernelEvent" or "BlueScreen" || e.Type.StartsWith("Critical", StringComparison.OrdinalIgnoreCase)).ToList();
        if (kernelTypes.Count > 0)
        {
            // Folder names look like "Kernel_117_<hash>": the second part is the live-dump / bug check code in hex.
            static uint? Code(string s) => uint.TryParse(s, System.Globalization.NumberStyles.HexNumber, null, out var c) ? c : null;
            var groups = kernelTypes.GroupBy(e => (e.Type, e.App)).OrderByDescending(g => g.Count()).ToList();
            var gpu = kernelTypes.Count(e => Code(e.App) is 0x116 or 0x117 or 0x141);
            var f = new Finding
            {
                Severity = Severity.Warning,
                Category = gpu * 2 >= kernelTypes.Count ? Categories.Graphics : Categories.Crashes,
                Title = gpu * 2 >= kernelTypes.Count
                    ? $"Graphics driver hung and was reset {Fmt.Plural(gpu, "time")} (Windows Error Reporting)"
                    : $"{Fmt.Plural(kernelTypes.Count, "system-level error report")} in Windows Error Reporting",
                Detail = "Windows Error Reporting holds reports for kernel or hardware-level problems (as opposed to ordinary app crashes). " +
                         $"Most recent: {Fmt.Ago(kernelTypes.Max(e => e.Time))}.",
                Recommendation = gpu > 0
                    ? "GPU timeouts usually come from the graphics driver, GPU overclocks, high temperatures or loose PCIe power cables. Clean-install the GPU driver first."
                    : "The codes below identify the failing component; search them online for specifics.",
                Source = "WER ReportArchive / ReportQueue",
            };
            foreach (var g in groups.Take(8))
            {
                var c = Code(g.Key.App);
                var meaning = c is { } cc && Knowledge.BugCheckCodes.Hint(cc) is not null ? $"  {Knowledge.BugCheckCodes.Name(cc)}" : "";
                f.Evidence.Add($"{g.Count(),3}×  {g.Key.Type} {g.Key.App}{meaning}  (latest {g.Max(e => e.Time):yyyy-MM-dd HH:mm})");
            }
            findings.Add(f);
        }

        // ---- CBS log: system file corruption ----
        findings.AddRange(ScanCbs(ctx));

        if (findings.Count == 0)
            findings.Add(new Finding
            {
                Severity = Severity.Good, Category = Categories.Crashes,
                Title = "No crash dumps or system error reports",
                Detail = $"No blue-screen dumps, kernel hang reports, or system-level error reports in the last {window.TotalDays:0} days.",
            });
        return findings;
    }

    private static List<Finding> ScanCbs(ScanContext ctx)
    {
        var path = Path.Combine(Win, @"Logs\CBS\CBS.log");
        var lines = new List<string>();
        try
        {
            if (!File.Exists(path)) return new();
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            const long tail = 8 * 1024 * 1024;
            if (fs.Length > tail) fs.Seek(-tail, SeekOrigin.End);
            using var sr = new StreamReader(fs, Encoding.UTF8);
            string? line;
            while ((line = sr.ReadLine()) is not null)
            {
                if (line.Contains("Cannot repair member file", StringComparison.OrdinalIgnoreCase) ||
                    line.Contains("Corrupt File:", StringComparison.OrdinalIgnoreCase) ||
                    line.Contains("CSI Payload Corrupt", StringComparison.OrdinalIgnoreCase))
                    lines.Add(line.Trim());
            }
            ctx.ScannedFiles.Add(path);
        }
        catch { return new(); }

        if (lines.Count == 0) return new();
        var f = new Finding
        {
            Severity = Severity.Warning, Category = Categories.Updates,
            Title = "Corrupted Windows system files were reported",
            Detail = $"The component store log (CBS.log) mentions {Fmt.Plural(lines.Count, "corrupt or unrepairable file entry")}. This can cause update failures, crashes, or broken features.",
            Recommendation = "Open Terminal (Admin) and run 'DISM /Online /Cleanup-Image /RestoreHealth', then 'sfc /scannow'. HealthLens never runs these for you.",
            Source = path,
        };
        foreach (var l in lines.TakeLast(5)) f.Evidence.Add(l.Length > 220 ? l[..220] + "…" : l);
        return new() { f };
    }

    private static Finding NeedsAdmin(string what, string path) => new()
    {
        Severity = Severity.Info, Category = Categories.Scanner,
        Title = $"Couldn't read {what}",
        Detail = $"'{path}' exists but can only be read with administrator rights.",
        Recommendation = "Click 'Restart as administrator' for a complete scan.",
        Source = path,
    };
}
