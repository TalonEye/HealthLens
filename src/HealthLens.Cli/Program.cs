using System.Diagnostics;
using HealthLens.Core;
using HealthLens.Core.History;
using HealthLens.Core.Monitoring;
using HealthLens.Core.Reporting;
using HealthLens.Core.Util;

// Headless scan: prints a text report; optional --html <path> writes an HTML report, --days N sets the look-back window.
// --inspect <pid|name> prints what one process is using instead of scanning.
var days = 7;
string? html = null, inspect = null;
var saveHistory = true;
for (int i = 0; i < args.Length; i++)
{
    if (args[i] == "--days" && i + 1 < args.Length && int.TryParse(args[++i], out var d)) days = Math.Clamp(d, 1, 90);
    else if (args[i] == "--html" && i + 1 < args.Length) html = args[++i];
    else if (args[i] == "--inspect" && i + 1 < args.Length) inspect = args[++i];
    else if (args[i] == "--no-history") saveHistory = false;
    else if (args[i] is "-h" or "--help")
    {
        Console.WriteLine("HealthLens.Cli [--days N] [--html report.html] [--no-history]\n" +
                          "HealthLens.Cli --inspect <pid or process name>\n" +
                          "Read-only Windows health scan. Scans are saved to %LOCALAPPDATA%\\HealthLens\\History unless --no-history is given.");
        return 0;
    }
}

Console.OutputEncoding = System.Text.Encoding.UTF8;

if (inspect is not null) return Inspect(inspect);

var engine = new ScanEngine { LookBack = TimeSpan.FromDays(days) };
var progress = new Progress<ScanProgress>(p => Console.Error.WriteLine($"  [{p.Completed,2}/{p.Total}] {p.CurrentCheck}"));
var result = await engine.RunAsync(progress);

Console.WriteLine(ReportExporter.ToText(result));

if (saveHistory)
{
    try
    {
        var history = new ScanHistory();
        var previous = history.Load().FirstOrDefault();
        var saved = history.Save(result);
        var cmp = ScanHistory.Compare(saved, previous);
        Console.WriteLine(cmp.Previous is null ? cmp.Summary : $"Compared with the scan from {cmp.Previous.StartedAt:yyyy-MM-dd HH:mm}: {cmp.Summary}");
        if (cmp.ElevationDiffers(result.WasElevated))
            Console.WriteLine("  (That scan ran with different rights, so some differences may come from that.)");
        foreach (var f in cmp.New) Console.WriteLine($"  NEW    [{f.Severity}] {f.Title}");
        foreach (var f in cmp.Worse) Console.WriteLine($"  WORSE  [{f.Severity}] {f.Title}");
        foreach (var f in cmp.Resolved) Console.WriteLine($"  FIXED  {f.Title}");
    }
    catch (Exception ex) { Console.Error.WriteLine($"Couldn't save scan history: {ex.Message}"); }
}

if (html is not null)
{
    File.WriteAllText(html, ReportExporter.ToHtml(result));
    Console.WriteLine($"HTML report written to {Path.GetFullPath(html)}");
}
return 0;

static int Inspect(string target)
{
    int pid;
    if (!int.TryParse(target, out pid))
    {
        var match = Process.GetProcessesByName(target.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? target[..^4] : target)
            .OrderByDescending(p => { try { return p.WorkingSet64; } catch { return 0; } }).FirstOrDefault();
        if (match is null) { Console.Error.WriteLine($"No running process named '{target}'."); return 1; }
        pid = match.Id;
    }
    var d = ProcessInspector.Inspect(pid);
    Console.WriteLine($"{d.Name} (PID {d.Pid})  {d.Description} {d.Company}");
    Console.WriteLine($"  Path:      {d.Path}");
    Console.WriteLine($"  Command:   {d.CommandLine}");
    Console.WriteLine($"  Parent:    {d.ParentName} ({d.ParentPid})   Started: {d.Started:yyyy-MM-dd HH:mm:ss}   User: {d.User}   Elevated: {d.Elevated}   Priority: {d.Priority}");
    Console.WriteLine($"  Memory:    working set {Fmt.Bytes(d.WorkingSet)} (peak {Fmt.Bytes(d.PeakWorkingSet)}), private {Fmt.Bytes(d.PrivateBytes)}, page faults {d.PageFaults:N0}");
    Console.WriteLine($"  Disk I/O:  read {Fmt.Bytes(d.ReadBytes)} ({d.ReadOps:N0} ops), written {Fmt.Bytes(d.WriteBytes)} ({d.WriteOps:N0} ops), other {Fmt.Bytes(d.OtherBytes)}");
    Console.WriteLine($"  Objects:   {d.ThreadCount} threads, {d.GdiObjects} GDI, {d.UserObjects} USER");
    if (d.Limitation is not null) Console.WriteLine($"  Note:      {d.Limitation}");
    Console.WriteLine("  Memory map (committed / reserved):");
    foreach (var k in d.Memory) Console.WriteLine($"    {k.Kind,-30} {Fmt.Bytes(k.Committed),10} / {Fmt.Bytes(k.Reserved),-10} {k.Allocations} allocations");
    Console.WriteLine($"    executable {Fmt.Bytes(d.ExecutableCommitted)}, writable {Fmt.Bytes(d.WritableCommitted)}, read-only {Fmt.Bytes(d.ReadOnlyCommitted)}, largest private block {Fmt.Bytes(d.LargestPrivateAllocation)}");
    Console.WriteLine($"  Largest modules ({d.Modules.Count} loaded):");
    foreach (var m in d.Modules.Take(8)) Console.WriteLine($"    {Fmt.Bytes(m.Committed),10}  {m.Path}");
    Console.WriteLine($"  Largest mapped files ({d.MappedFiles.Count}):");
    foreach (var m in d.MappedFiles.Take(6)) Console.WriteLine($"    {Fmt.Bytes(m.Committed),10}  {m.Path}");
    Console.WriteLine($"  Busiest threads:");
    foreach (var t in d.Threads.Take(5)) Console.WriteLine($"    TID {t.Id,-7} {t.CpuSeconds,8:0.0}s CPU  prio {t.Priority,2}  {t.State}");
    Console.WriteLine($"  Network ({d.Connections.Count}):");
    foreach (var c in d.Connections.Take(10)) Console.WriteLine($"    {c.Protocol,-6} {c.Local,-28} {c.Remote,-28} {c.State}");
    return 0;
}
