using System.Windows.Media;
using HealthLens.Core;
using HealthLens.Core.History;
using HealthLens.Core.Monitoring;
using HealthLens.Core.Util;

namespace HealthLens.App;

/// <summary>One row in the live process table. Updated in place every sample so selection and sorting survive.</summary>
public sealed class ProcessRowVm : Observable
{
    private const int HistoryLength = 60;
    private readonly Queue<double> _cpuHistory = new();

    public ProcessRowVm(int pid, string name) { Pid = pid; Name = name; }

    public int Pid { get; }
    public string Name { get; }

    public double Cpu { get; private set; }
    public long Memory { get; private set; }          // private bytes (memory only this process owns)
    public long WorkingSet { get; private set; }      // memory currently in RAM
    public double DiskRate { get; private set; }      // read + write bytes/s
    public double ReadRate { get; private set; }
    public double WriteRate { get; private set; }
    public double Gpu { get; private set; }
    public string? GpuEngine { get; private set; }
    public long GpuDedicated { get; private set; }
    public long GpuShared { get; private set; }
    public int Connections { get; private set; }
    public int Threads { get; private set; }
    public int Handles { get; private set; }
    public bool Restricted { get; private set; }
    public double[] CpuHistory { get; private set; } = Array.Empty<double>();

    public string CpuText => Restricted ? "–" : Cpu < 0.05 ? "0%" : $"{Cpu:0.0}%";
    public string MemoryText => Fmt.Bytes(Memory);
    public string DiskText => DiskRate < 1024 ? "0 B/s" : $"{Fmt.Bytes(DiskRate)}/s";
    public string GpuText => Gpu < 0.05 ? "" : $"{Gpu:0.0}%";
    public string NetText => Connections == 0 ? "" : Connections.ToString();

    private static readonly string[] Changed =
    {
        nameof(Cpu), nameof(Memory), nameof(WorkingSet), nameof(DiskRate), nameof(ReadRate), nameof(WriteRate), nameof(Gpu),
        nameof(GpuEngine), nameof(GpuDedicated), nameof(GpuShared), nameof(Connections), nameof(Threads), nameof(Handles),
        nameof(Restricted), nameof(CpuHistory), nameof(CpuText), nameof(MemoryText), nameof(DiskText), nameof(GpuText), nameof(NetText),
    };

    public void Update(ProcessSample s)
    {
        Cpu = s.CpuPercent; Memory = s.PrivateBytes; WorkingSet = s.WorkingSet;
        ReadRate = s.ReadBytesPerSec; WriteRate = s.WriteBytesPerSec; DiskRate = s.ReadBytesPerSec + s.WriteBytesPerSec;
        Gpu = s.GpuPercent; GpuEngine = s.GpuEngine; GpuDedicated = s.GpuDedicatedBytes; GpuShared = s.GpuSharedBytes;
        Connections = s.Connections; Threads = s.Threads; Handles = s.Handles; Restricted = s.Restricted;
        _cpuHistory.Enqueue(s.CpuPercent);
        while (_cpuHistory.Count > HistoryLength) _cpuHistory.Dequeue();
        CpuHistory = _cpuHistory.ToArray();
        foreach (var n in Changed) Raise(n);
    }
}

/// <summary>A bar in "What it's using": one part of the PC and how much of it this process takes.</summary>
public sealed record PartVm(string Glyph, string Part, string Value, string Detail, double Fraction, Brush Brush);

public sealed record MemoryKindVm(string Kind, string Description, string Committed, string Reserved, double Fraction, Brush Brush);

public sealed record MappedItemVm(string Name, string Folder, string Size);

/// <summary>Detail panel for the selected process: static facts from <see cref="ProcessInspector"/> plus live bars.</summary>
public sealed class ProcessDetailVm : Observable
{
    private static readonly Brush CpuBrush = Make("#4F8CFF"), RamBrush = Make("#B07CFF"), DiskBrush = Make("#3CCB7F"),
        GpuBrush = Make("#F2B134"), NetBrush = Make("#36C2CF"), CodeBrush = Make("#5D6B82");

    public ProcessDetailVm(ProcessDetails d, ProcessRowVm? row, ulong totalRam)
    {
        Model = d;
        Row = row;
        _totalRam = totalRam;

        Title = d.Description ?? d.Name;
        Subtitle = string.Join(" · ", new[] { $"{d.Name}.exe", $"PID {d.Pid}", d.Company, d.Version is null ? null : $"v{d.Version}" }.Where(s => !string.IsNullOrEmpty(s)));

        var facts = new List<(string, string)>();
        if (d.Path is not null) facts.Add(("File", d.Path));
        if (d.ParentPid is > 0) facts.Add(("Started by", $"{d.ParentName} (PID {d.ParentPid})"));
        if (d.Started is { } st) facts.Add(("Running since", $"{st:yyyy-MM-dd HH:mm:ss} ({Fmt.Ago(st).Replace(" ago", "")})"));
        if (d.User is not null) facts.Add(("Runs as", d.User + (d.Elevated == true ? " (administrator)" : "")));
        if (d.Priority is not null) facts.Add(("Priority", d.Priority));
        facts.Add(("Threads", $"{d.ThreadCount:N0}   ·   GDI objects {d.GdiObjects:N0}   ·   window objects {d.UserObjects:N0}"));
        facts.Add(("Disk & file I/O since start", $"read {Fmt.Bytes(d.ReadBytes)} ({d.ReadOps:N0} reads), wrote {Fmt.Bytes(d.WriteBytes)} ({d.WriteOps:N0} writes)"));
        facts.Add(("Page faults", $"{d.PageFaults:N0}   ·   peak RAM {Fmt.Bytes(d.PeakWorkingSet)}"));
        // Last, because browser and Electron command lines can run to many lines.
        if (d.CommandLine is not null) facts.Add(("Command line", d.CommandLine));
        Facts = facts.Select(f => new KeyValuePair<string, string>(f.Item1, f.Item2)).ToList();

        long total = Math.Max(1, d.Memory.Sum(m => m.Committed));
        var brushes = new[] { RamBrush, CodeBrush, NetBrush, CpuBrush };
        MemoryKinds = d.Memory.Select((m, i) => new MemoryKindVm(m.Kind, m.Description, Fmt.Bytes(m.Committed),
            m.Reserved > 0 ? $"+ {Fmt.Bytes(m.Reserved)} reserved" : "", (double)m.Committed / total, brushes[i % brushes.Length])).ToList();
        MemoryProtection = d.Memory.Count == 0 ? "" :
            $"By access: {Fmt.Bytes(d.ExecutableCommitted)} executable code · {Fmt.Bytes(d.WritableCommitted)} writable data · {Fmt.Bytes(d.ReadOnlyCommitted)} read-only" +
            (d.LargestPrivateAllocation > 0 ? $" · largest single block {Fmt.Bytes(d.LargestPrivateAllocation)}" : "");
        Modules = d.Modules.Take(20).Select(ToItem).ToList();
        MappedFiles = d.MappedFiles.Take(12).Select(ToItem).ToList();
        ModulesHeader = $"Loaded code: {Fmt.Plural(d.Modules.Count, "module")} (largest first)";
        MappedHeader = $"Mapped files & shared memory: {d.MappedFiles.Count}";
        Threads = d.Threads.Take(12).Select(t => $"Thread {t.Id,-7} {t.CpuSeconds,8:0.0} s CPU   priority {t.Priority,2}   {t.State}").ToList();
        ThreadsHeader = $"Busiest threads (of {d.ThreadCount:N0})";
        Connections = d.Connections.Take(40).Select(c => $"{c.Protocol,-6} {c.Local,-30} {(string.IsNullOrEmpty(c.Remote) ? "" : "→ " + c.Remote),-32} {c.State}").ToList();
        ConnectionsHeader = d.Connections.Count == 0 ? "Network: no open connections" : $"Network: {Fmt.Plural(d.Connections.Count, "connection")}";
        RefreshLive();
    }

    private readonly ulong _totalRam;
    public ProcessDetails Model { get; }
    public ProcessRowVm? Row { get; }
    public string Title { get; }
    public string Subtitle { get; }
    public string? Limitation => Model.Limitation;
    public bool HasLimitation => Model.Limitation is not null;
    public IReadOnlyList<KeyValuePair<string, string>> Facts { get; }
    public IReadOnlyList<MemoryKindVm> MemoryKinds { get; }
    public bool HasMemoryMap => MemoryKinds.Count > 0;
    public string MemoryProtection { get; }
    public IReadOnlyList<MappedItemVm> Modules { get; }
    public IReadOnlyList<MappedItemVm> MappedFiles { get; }
    public string ModulesHeader { get; }
    public string MappedHeader { get; }
    public IReadOnlyList<string> Threads { get; }
    public string ThreadsHeader { get; }
    public IReadOnlyList<string> Connections { get; }
    public string ConnectionsHeader { get; }
    public string InspectedAt { get; } = $"Details read at {DateTime.Now:HH:mm:ss}";

    private IReadOnlyList<PartVm> _parts = Array.Empty<PartVm>();
    public IReadOnlyList<PartVm> Parts { get => _parts; private set => Set(ref _parts, value); }

    /// <summary>Rebuilds the live "what it's using" bars from the latest sample.</summary>
    public void RefreshLive()
    {
        var r = Row;
        if (r is null) { Parts = Array.Empty<PartVm>(); return; }
        double ramShare = _totalRam == 0 ? 0 : (double)r.WorkingSet / _totalRam;
        const double diskScale = 100d * 1024 * 1024; // bar full at 100 MB/s
        Parts = new List<PartVm>
        {
            new("", "Processor (CPU)", r.Restricted ? "–" : $"{r.Cpu:0.0}%",
                $"of all {Environment.ProcessorCount} logical cores", r.Cpu / 100, CpuBrush),
            new("", "Memory (RAM)", Fmt.Bytes(r.WorkingSet),
                $"{ramShare:P1} of your RAM is holding this process · {Fmt.Bytes(r.Memory)} is private to it", ramShare, RamBrush),
            new("", "Disk & file I/O", r.DiskRate < 1024 ? "idle" : $"{Fmt.Bytes(r.DiskRate)}/s",
                $"reading {Fmt.Bytes(r.ReadRate)}/s · writing {Fmt.Bytes(r.WriteRate)}/s", Math.Min(1, r.DiskRate / diskScale), DiskBrush),
            new("", "Graphics (GPU)", r.Gpu < 0.05 ? "idle" : $"{r.Gpu:0.0}%",
                (r.GpuEngine is null ? "" : $"busiest engine: {r.GpuEngine} · ") + $"video memory {Fmt.Bytes(r.GpuDedicated)} dedicated, {Fmt.Bytes(r.GpuShared)} shared",
                r.Gpu / 100, GpuBrush),
            new("", "Network", r.Connections == 0 ? "none" : $"{r.Connections} open",
                "TCP connections and UDP ports this process owns (listed below)", 0, NetBrush),
        };
    }

    private static MappedItemVm ToItem(MappedItem m)
    {
        var name = m.Path.Contains('\\') ? System.IO.Path.GetFileName(m.Path) : m.Path;
        var folder = m.Path.Contains('\\') ? System.IO.Path.GetDirectoryName(m.Path) ?? "" : "";
        return new MappedItemVm(name, folder, Fmt.Bytes(m.Committed));
    }

    private static Brush Make(string hex)
    {
        var b = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        b.Freeze();
        return b;
    }
}

/// <summary>A past scan in the History tab.</summary>
public sealed class HistoryRowVm
{
    public HistoryRowVm(ScanRecord r, bool isLatest) { Model = r; IsLatest = isLatest; }
    public ScanRecord Model { get; }
    public bool IsLatest { get; }
    public string When => Model.StartedAt.ToString("ddd d MMM yyyy  HH:mm") + (IsLatest ? "  (latest)" : "");
    public string Score => Model.Score.ToString();
    public Brush ScoreBrush => Model.Score >= 85 ? Look.Good : Model.Score >= 60 ? Look.Warning : Look.Critical;
    public string Counts => $"{Model.Critical} critical · {Model.Warnings} warnings · {Model.Infos} info";
    public string Mode => Model.WasElevated ? "administrator" : "standard user";
}

/// <summary>A finding that appeared, got worse, or went away between two scans.</summary>
public sealed record ChangeVm(string Label, string Title, string Category, Brush Brush);
