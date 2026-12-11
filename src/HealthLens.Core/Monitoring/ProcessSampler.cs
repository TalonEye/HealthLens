using System.Diagnostics;
using System.Text.RegularExpressions;

namespace HealthLens.Core.Monitoring;

/// <summary>What one process is using right now.</summary>
public sealed record ProcessSample(
    int Pid,
    string Name,
    double CpuPercent,
    long WorkingSet,
    long PrivateBytes,
    double ReadBytesPerSec,
    double WriteBytesPerSec,
    double OtherIoBytesPerSec,
    double GpuPercent,
    string? GpuEngine,
    long GpuDedicatedBytes,
    long GpuSharedBytes,
    int Threads,
    int Handles,
    int Connections,
    bool Restricted);

/// <summary>
/// Measures every process on each tick: CPU and I/O from deltas of the process's own counters, memory from the
/// system process list, GPU from Windows' "GPU Engine" performance counters, and network connections from the
/// TCP/UDP tables. Uses read-only queries only.
/// </summary>
internal sealed class ProcessSampler
{
    private sealed record Prev(long Created, long CpuTicks, ulong Read, ulong Write, ulong Other);

    private Dictionary<int, Prev> _prev = new();
    private DateTime _last = DateTime.UtcNow;
    private readonly GpuSampler _gpu = new();
    private readonly int _cores = Environment.ProcessorCount;

    public double GpuTotalPercent { get; private set; }
    public bool GpuAvailable => _gpu.Available;

    public List<ProcessSample> Sample(IReadOnlyList<NetConnection> connections)
    {
        var now = DateTime.UtcNow;
        var secs = Math.Max(0.1, (now - _last).TotalSeconds);
        _last = now;

        var gpu = _gpu.Sample();
        GpuTotalPercent = gpu.Total;
        var connCount = connections.GroupBy(c => c.Pid).ToDictionary(g => g.Key, g => g.Count());

        var next = new Dictionary<int, Prev>();
        var list = new List<ProcessSample>();
        foreach (var p in Process.GetProcesses())
        {
            using (p)
            {
                if (p.Id == 0) continue; // "System Idle Process" is not a real process
                string name; int threads = 0, handles = 0; long ws = 0, priv = 0;
                try { name = p.ProcessName; } catch { continue; }
                try { threads = p.Threads.Count; } catch { }
                try { handles = p.HandleCount; } catch { }
                try { ws = p.WorkingSet64; } catch { }
                try { priv = p.PrivateMemorySize64; } catch { }

                double cpu = 0, rd = 0, wr = 0, other = 0;
                bool restricted = true;
                using (var h = Native.Open(p.Id, Native.PROCESS_QUERY_LIMITED_INFORMATION))
                {
                    if (h is not null && Native.GetProcessTimes(h, out var created, out _, out var kernel, out var user))
                    {
                        restricted = false;
                        Native.GetProcessIoCounters(h, out var io);
                        var cur = new Prev(created, kernel + user, io.ReadTransferCount, io.WriteTransferCount, io.OtherTransferCount);
                        // Same PID with a different start time is a different process: don't diff against it.
                        if (_prev.TryGetValue(p.Id, out var before) && before.Created == created)
                        {
                            cpu = Math.Clamp((cur.CpuTicks - before.CpuTicks) / 1e7 / secs / _cores * 100, 0, 100);
                            rd = Delta(cur.Read, before.Read) / secs;
                            wr = Delta(cur.Write, before.Write) / secs;
                            other = Delta(cur.Other, before.Other) / secs;
                        }
                        next[p.Id] = cur;
                    }
                }

                gpu.PerPid.TryGetValue(p.Id, out var g);
                gpu.Memory.TryGetValue(p.Id, out var gm);
                list.Add(new ProcessSample(p.Id, name, cpu, ws, priv, rd, wr, other, g.Percent, g.Engine, gm.Dedicated, gm.Shared,
                    threads, handles, connCount.GetValueOrDefault(p.Id), restricted));
            }
        }
        _prev = next;
        return list;
    }

    private static double Delta(ulong now, ulong before) => now >= before ? now - before : 0;
}

/// <summary>
/// Reads per-process GPU use from the "GPU Engine" and "GPU Process Memory" performance counters (the same source
/// Task Manager uses). Instance names look like "pid_1234_luid_0x..._phys_0_eng_0_engtype_3D".
/// </summary>
internal sealed class GpuSampler
{
    private static readonly Regex Instance = new(@"pid_(?<pid>\d+)_.*?(?:engtype_(?<eng>.+))?$", RegexOptions.Compiled);

    private readonly PerformanceCounterCategory? _engines, _memory;
    private InstanceDataCollection? _prev;

    public bool Available { get; private set; }

    public GpuSampler()
    {
        try
        {
            if (PerformanceCounterCategory.Exists("GPU Engine")) { _engines = new PerformanceCounterCategory("GPU Engine"); Available = true; }
            if (PerformanceCounterCategory.Exists("GPU Process Memory")) _memory = new PerformanceCounterCategory("GPU Process Memory");
        }
        catch { Available = false; }
    }

    public (Dictionary<int, (double Percent, string? Engine)> PerPid, Dictionary<int, (long Dedicated, long Shared)> Memory, double Total) Sample()
    {
        var perPid = new Dictionary<int, (double, string?)>();
        var mem = new Dictionary<int, (long, long)>();
        double total = 0;
        if (!Available || _engines is null) return (perPid, mem, total);

        try
        {
            var util = _engines.ReadCategory()["Utilization Percentage"];
            if (util is not null && _prev is not null)
            {
                // Sum each engine type per process, then take the busiest engine (Task Manager does the same).
                var byPidEngine = new Dictionary<(int, string), double>();
                var byEngine = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase);
                foreach (InstanceData d in util.Values)
                {
                    var before = _prev[d.InstanceName];
                    if (before is null) continue;
                    var m = Instance.Match(d.InstanceName);
                    if (!m.Success || !int.TryParse(m.Groups["pid"].Value, out var pid)) continue;
                    var eng = m.Groups["eng"].Success ? m.Groups["eng"].Value : "Other";
                    double v;
                    try { v = CounterSample.Calculate(before.Sample, d.Sample); } catch { continue; }
                    if (v <= 0 || double.IsNaN(v)) continue;
                    byPidEngine[(pid, eng)] = byPidEngine.GetValueOrDefault((pid, eng)) + v;
                    byEngine[eng] = byEngine.GetValueOrDefault(eng) + v;
                }
                foreach (var grp in byPidEngine.GroupBy(k => k.Key.Item1))
                {
                    var top = grp.OrderByDescending(k => k.Value).First();
                    perPid[grp.Key] = (Math.Min(100, top.Value), top.Key.Item2);
                }
                total = byEngine.Count == 0 ? 0 : Math.Min(100, byEngine.Values.Max());
            }
            _prev = util;
        }
        catch { Available = false; }

        if (_memory is not null)
        {
            try
            {
                var cat = _memory.ReadCategory();
                var ded = cat["Dedicated Usage"];
                var shr = cat["Shared Usage"];
                if (ded is not null)
                    foreach (InstanceData d in ded.Values)
                    {
                        var m = Instance.Match(d.InstanceName);
                        if (!m.Success || !int.TryParse(m.Groups["pid"].Value, out var pid)) continue;
                        var s = shr?[d.InstanceName]?.RawValue ?? 0;
                        var cur = mem.GetValueOrDefault(pid);
                        mem[pid] = (cur.Item1 + d.RawValue, cur.Item2 + s);
                    }
            }
            catch { }
        }
        return (perPid, mem, total);
    }
}
