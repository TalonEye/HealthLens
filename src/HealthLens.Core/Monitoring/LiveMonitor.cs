using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using HealthLens.Core.Knowledge;

namespace HealthLens.Core.Monitoring;

public sealed record LiveSnapshot(
    DateTime Time,
    double CpuPercent,
    double MemoryPercent,
    ulong MemoryUsed,
    ulong MemoryTotal,
    double DiskActivePercent,
    double NetDownBytesPerSec,
    double NetUpBytesPerSec,
    double GpuPercent,
    bool GpuAvailable,
    IReadOnlyList<ProcessSample> Processes,
    IReadOnlyList<NetConnection> Connections);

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
    private readonly ProcessSampler _procs = new();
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
        _procs.Sample(Array.Empty<NetConnection>()); // baseline for CPU / I/O / GPU deltas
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

            // Every process: CPU, memory, disk I/O, GPU and network connections.
            var conns = NetConnections.All();
            var processes = _procs.Sample(conns);

            Sampled?.Invoke(new LiveSnapshot(
                DateTime.Now, cpu, mem.dwMemoryLoad, mem.ullTotalPhys - mem.ullAvailPhys, mem.ullTotalPhys, disk, down, up,
                _procs.GpuTotalPercent, _procs.GpuAvailable, processes, conns));
        }
        catch { }
        finally { Interlocked.Exchange(ref _busy, 0); }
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
