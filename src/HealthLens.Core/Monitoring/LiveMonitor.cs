using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using HealthLens.Core.Knowledge;

namespace HealthLens.Core.Monitoring;

public sealed record ProcessUsage(string Name, int Pid, double CpuPercent, long MemoryBytes);

public sealed record LiveSnapshot(
    DateTime Time,
    double CpuPercent,
    double MemoryPercent,
    ulong MemoryUsed,
    ulong MemoryTotal,
    double DiskActivePercent,
    double NetDownBytesPerSec,
    double NetUpBytesPerSec,
    IReadOnlyList<ProcessUsage> TopCpu,
    IReadOnlyList<ProcessUsage> TopMemory);

public sealed record LiveEvent(DateTime Time, Severity Severity, string Log, string Provider, int Id, string Title, string Message);

/// <summary>
/// Samples system load every couple of seconds and watches the System/Application logs for new
/// problems as they happen. Purely observational.
/// </summary>
public sealed class LiveMonitor : IDisposable
{
    public event Action<LiveSnapshot>? Sampled;
    public event Action<LiveEvent>? EventRaised;

    private readonly TimeSpan _interval;
    private Timer? _timer;
    private PerformanceCounter? _cpu, _disk;
    private readonly List<EventLogWatcher> _watchers = new();
    private Dictionary<int, (TimeSpan Cpu, string Name)> _lastProc = new();
    private DateTime _lastSample;
    private long _lastRx, _lastTx;
    private int _busy;

    public LiveMonitor(TimeSpan? interval = null) => _interval = interval ?? TimeSpan.FromSeconds(2);

    public void Start()
    {
        try { _cpu = new PerformanceCounter("Processor Information", "% Processor Utility", "_Total"); _cpu.NextValue(); }
        catch { try { _cpu = new PerformanceCounter("Processor", "% Processor Time", "_Total"); _cpu.NextValue(); } catch { _cpu = null; } }
        try { _disk = new PerformanceCounter("PhysicalDisk", "% Idle Time", "_Total"); _disk.NextValue(); } catch { _disk = null; }
        (_lastRx, _lastTx) = NetTotals();
        _lastProc = ProcTimes();
        _lastSample = DateTime.UtcNow;

        foreach (var log in new[] { "System", "Application" })
        {
            try
            {
                var w = new EventLogWatcher(new EventLogQuery(log, PathType.LogName, "*[System[(Level=1 or Level=2 or Level=3)]]"));
                w.EventRecordWritten += (_, e) => OnEvent(log, e);
                w.Enabled = true;
                _watchers.Add(w);
            }
            catch { /* log not accessible */ }
        }

        _timer = new Timer(_ => Sample(), null, _interval, _interval);
    }

    private void OnEvent(string log, EventRecordWrittenEventArgs e)
    {
        using var r = e.EventRecord;
        if (r is null) return;
        var provider = r.ProviderName ?? "?";
        if (EventKnowledgeBase.IsIgnored(provider, r.Id)) return;
        var known = EventKnowledgeBase.Lookup(provider, r.Id);
        if (r.Level == 3 && known is null) return; // unknown warnings are noise

        string msg;
        try { msg = r.FormatDescription() ?? ""; } catch { msg = ""; }
        msg = msg.Replace("\r", " ").Replace("\n", " ").Trim();
        if (msg.Length > 400) msg = msg[..400] + "…";

        var sev = known?.Severity ?? (r.Level == 1 ? Severity.Warning : Severity.Info);
        EventRaised?.Invoke(new LiveEvent(r.TimeCreated ?? DateTime.Now, sev, log, provider, r.Id,
            known?.Title ?? $"{provider} reported an {(r.Level == 1 ? "critical event" : "error")} (#{r.Id})", msg));
    }

    private void Sample()
    {
        if (Interlocked.Exchange(ref _busy, 1) == 1) return;
        try
        {
            var now = DateTime.UtcNow;
            var secs = Math.Max(0.1, (now - _lastSample).TotalSeconds);
            _lastSample = now;

            double cpu = 0, disk = 0;
            try { cpu = Math.Min(100, _cpu?.NextValue() ?? 0); } catch { }
            try { disk = _disk is null ? 0 : Math.Clamp(100 - _disk.NextValue(), 0, 100); } catch { }

            var mem = new MEMORYSTATUSEX { dwLength = (uint)Marshal.SizeOf<MEMORYSTATUSEX>() };
            GlobalMemoryStatusEx(ref mem);

            var (rx, tx) = NetTotals();
            var down = Math.Max(0, rx - _lastRx) / secs;
            var up = Math.Max(0, tx - _lastTx) / secs;
            (_lastRx, _lastTx) = (rx, tx);

            // Per-process CPU from TotalProcessorTime deltas.
            var cur = ProcTimes();
            var cores = Environment.ProcessorCount;
            var usage = new List<ProcessUsage>();
            foreach (var p in Process.GetProcesses())
            {
                using (p)
                {
                    long ws = 0;
                    try { ws = p.WorkingSet64; } catch { }
                    double pct = 0;
                    if (cur.TryGetValue(p.Id, out var c) && _lastProc.TryGetValue(p.Id, out var prev))
                        pct = Math.Max(0, (c.Cpu - prev.Cpu).TotalSeconds / secs / cores * 100);
                    if (p.Id != 0) usage.Add(new ProcessUsage(p.ProcessName, p.Id, pct, ws));
                }
            }
            _lastProc = cur;

            // Group multi-process apps (browsers, Discord, …) the way Task Manager does.
            var grouped = usage.GroupBy(u => u.Name, StringComparer.OrdinalIgnoreCase)
                .Select(g => new ProcessUsage(g.Count() > 1 ? $"{g.Key} ({g.Count()})" : g.Key, g.First().Pid, g.Sum(x => x.CpuPercent), g.Sum(x => x.MemoryBytes)))
                .ToList();

            Sampled?.Invoke(new LiveSnapshot(
                DateTime.Now, cpu, mem.dwMemoryLoad, mem.ullTotalPhys - mem.ullAvailPhys, mem.ullTotalPhys, disk, down, up,
                grouped.Where(u => u.Name != "Idle").OrderByDescending(u => u.CpuPercent).Take(8).ToList(),
                grouped.OrderByDescending(u => u.MemoryBytes).Take(8).ToList()));
        }
        catch { }
        finally { Interlocked.Exchange(ref _busy, 0); }
    }

    private static Dictionary<int, (TimeSpan Cpu, string Name)> ProcTimes()
    {
        var d = new Dictionary<int, (TimeSpan Cpu, string Name)>();
        foreach (var p in Process.GetProcesses())
            using (p)
            {
                try { d[p.Id] = (p.TotalProcessorTime, p.ProcessName); } catch { /* protected process */ }
            }
        return d;
    }

    private static (long Rx, long Tx) NetTotals()
    {
        long rx = 0, tx = 0;
        try
        {
            foreach (var n in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (n.OperationalStatus != OperationalStatus.Up || n.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                var s = n.GetIPStatistics();
                rx += s.BytesReceived; tx += s.BytesSent;
            }
        }
        catch { }
        return (rx, tx);
    }

    public void Dispose()
    {
        _timer?.Dispose();
        foreach (var w in _watchers) { try { w.Enabled = false; w.Dispose(); } catch { } }
        _watchers.Clear();
        _cpu?.Dispose();
        _disk?.Dispose();
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MEMORYSTATUSEX
    {
        public uint dwLength, dwMemoryLoad;
        public ulong ullTotalPhys, ullAvailPhys, ullTotalPageFile, ullAvailPageFile, ullTotalVirtual, ullAvailVirtual, ullAvailExtendedVirtual;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GlobalMemoryStatusEx(ref MEMORYSTATUSEX lpBuffer);
}
