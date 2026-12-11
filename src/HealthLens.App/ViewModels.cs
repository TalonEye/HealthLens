using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Windows.Data;
using System.Windows.Media;
using HealthLens.Core;
using HealthLens.Core.Monitoring;
using HealthLens.Core.Util;

namespace HealthLens.App;

public abstract class Observable : INotifyPropertyChanged
{
    public event PropertyChangedEventHandler? PropertyChanged;
    protected void Raise([CallerMemberName] string? name = null) => PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
    protected bool Set<T>(ref T field, T value, [CallerMemberName] string? name = null)
    {
        if (EqualityComparer<T>.Default.Equals(field, value)) return false;
        field = value;
        Raise(name);
        return true;
    }
}

internal static class Look
{
    public static readonly Brush Critical = Freeze("#F25F5C");
    public static readonly Brush Warning = Freeze("#F2B134");
    public static readonly Brush Info = Freeze("#4F8CFF");
    public static readonly Brush Good = Freeze("#3CCB7F");

    public static Brush For(Severity s) => s switch
    {
        Severity.Critical => Critical, Severity.Warning => Warning, Severity.Info => Info, _ => Good,
    };

    // Segoe Fluent / MDL2 glyphs
    public static string Glyph(Severity s) => s switch
    {
        Severity.Critical => "", Severity.Warning => "", Severity.Info => "", _ => "",
    };

    private static Brush Freeze(string hex)
    {
        var b = new SolidColorBrush((Color)ColorConverter.ConvertFromString(hex));
        b.Freeze();
        return b;
    }
}

public sealed class FindingVm
{
    public FindingVm(Finding f, bool isNew = false) { Model = f; IsNew = isNew; }
    public Finding Model { get; }
    /// <summary>True when this problem wasn't in the previous scan.</summary>
    public bool IsNew { get; }
    public string Title => Model.Title;
    public string Detail => Model.Detail;
    public string Recommendation => Model.Recommendation ?? "";
    public bool HasRecommendation => !string.IsNullOrEmpty(Model.Recommendation);
    public string Header => $"{SeverityLabel} · {Model.Category}".ToUpperInvariant();
    public string SeverityLabel => Model.Severity switch { Severity.Good => "Passed", var s => s.ToString() };
    public bool HasDetails => Model.Evidence.Count > 0 || !string.IsNullOrEmpty(Model.Source);
    public bool HasEvidence => Model.Evidence.Count > 0;
    public string EvidenceText => string.Join(Environment.NewLine, Model.Evidence);
    public string SourceText => string.IsNullOrEmpty(Model.Source) ? "" : $"Source: {Model.Source}";
    public Brush Accent => Look.For(Model.Severity);
    public string Glyph => Look.Glyph(Model.Severity);
}

public sealed class LiveEventVm
{
    public LiveEventVm(LiveEvent e) => Model = e;
    public LiveEvent Model { get; }
    public string Time => Model.Time.ToString("HH:mm:ss");
    public string Title => Model.Title;
    public string Message => Model.Message;
    public string Source => $"{Model.Log} · {Model.Provider} · Event {Model.Id}";
    public Brush Accent => Look.For(Model.Severity);
    public string Glyph => Look.Glyph(Model.Severity);
}

public sealed class MainViewModel : Observable
{
    public const string AllCategories = "All categories";

    public ObservableCollection<FindingVm> Findings { get; } = new();
    public ICollectionView FindingsView { get; }
    public ObservableCollection<string> Categories { get; } = new() { AllCategories };
    public ObservableCollection<LogSourceSummary> Logs { get; } = new();
    public ObservableCollection<string> Files { get; } = new();
    public ObservableCollection<LiveEventVm> LiveEvents { get; } = new();
    public ObservableCollection<ProcessRowVm> Processes { get; } = new();
    public ListCollectionView ProcessesView { get; }
    public ObservableCollection<HistoryRowVm> HistoryRows { get; } = new();
    public ObservableCollection<ChangeVm> Changes { get; } = new();

    public MainViewModel()
    {
        FindingsView = CollectionViewSource.GetDefaultView(Findings);
        FindingsView.Filter = o => o is FindingVm f && Matches(f);

        ProcessesView = (ListCollectionView)CollectionViewSource.GetDefaultView(Processes);
        ProcessesView.Filter = o => o is ProcessRowVm p && MatchesProcess(p);
        ProcessesView.SortDescriptions.Add(new SortDescription(nameof(ProcessRowVm.Cpu), ListSortDirection.Descending));
        // Re-sort as values change, for whichever column the user sorts by.
        foreach (var p in new[] { nameof(ProcessRowVm.Cpu), nameof(ProcessRowVm.Memory), nameof(ProcessRowVm.DiskRate), nameof(ProcessRowVm.Gpu),
                                  nameof(ProcessRowVm.Connections), nameof(ProcessRowVm.Threads), nameof(ProcessRowVm.Handles) })
            ProcessesView.LiveSortingProperties.Add(p);
        ProcessesView.IsLiveSorting = true;
    }

    // ---- Scan state ----
    private bool _isScanning;
    public bool IsScanning { get => _isScanning; set { Set(ref _isScanning, value); Raise(nameof(CanScan)); Raise(nameof(NoResult)); } }
    public bool CanScan => !IsScanning;

    private string _status = "Ready.";
    public string Status { get => _status; set => Set(ref _status, value); }

    private double _progress;
    public double Progress { get => _progress; set => Set(ref _progress, value); }

    private ScanResult? _result;
    public ScanResult? Result
    {
        get => _result;
        set
        {
            Set(ref _result, value);
            foreach (var n in new[] { nameof(HasResult), nameof(NoResult), nameof(ScoreText), nameof(ScoreBrush), nameof(ScoreLabel), nameof(Critical), nameof(Warnings), nameof(Infos), nameof(Goods),
                                      nameof(ChipAll), nameof(ChipProblems), nameof(ChipCritical), nameof(ChipWarning), nameof(ChipInfo), nameof(ChipGood), nameof(LogsHeader), nameof(FilesHeader), nameof(ScanSummary) })
                Raise(n);
        }
    }

    public bool HasResult => Result is not null;
    public bool NoResult => Result is null && !IsScanning;
    public string ScoreText => Result?.HealthScore.ToString() ?? "–";
    public string ScoreLabel => Result is null ? "Health score" : Result.HealthScore switch { >= 85 => "Healthy", >= 60 => "Needs attention", _ => "Problems found" };
    public Brush ScoreBrush => Result is null ? Look.Info : Result.HealthScore >= 85 ? Look.Good : Result.HealthScore >= 60 ? Look.Warning : Look.Critical;
    public int Critical => Result?.Count(Severity.Critical) ?? 0;
    public int Warnings => Result?.Count(Severity.Warning) ?? 0;
    public int Infos => Result?.Count(Severity.Info) ?? 0;
    public int Goods => Result?.Count(Severity.Good) ?? 0;
    public string ChipAll => $"All ({Result?.Findings.Count ?? 0})";
    public string ChipProblems => $"Problems ({Critical + Warnings})";
    public string ChipCritical => $"Critical ({Critical})";
    public string ChipWarning => $"Warnings ({Warnings})";
    public string ChipInfo => $"Info ({Infos})";
    public string ChipGood => $"Passed ({Goods})";
    public string LogsHeader => Result is null ? "Logs scanned" : $"Logs scanned ({Result.Logs.Count})";
    public string FilesHeader => Result is null ? "Files examined" : $"Files examined ({Result.ScannedFiles.Count})";
    public string ScanSummary => Result is null ? "" :
        $"Last scan {Result.StartedAt:HH:mm} · {Result.Duration.TotalSeconds:0}s · {Result.LogCoverage} · {Result.ScannedFiles.Count} files · {(Result.WasElevated ? "administrator" : "standard user")}";

    public bool IsElevated { get; } = Env.IsElevated();
    public bool ShowAdminButton => !IsElevated;

    // ---- Filters ----
    private string _severityFilter = "Problems";
    public string SeverityFilter { get => _severityFilter; set { if (Set(ref _severityFilter, value)) FindingsView.Refresh(); } }

    private string _category = AllCategories;
    public string SelectedCategory { get => _category; set { if (Set(ref _category, value ?? AllCategories)) FindingsView.Refresh(); } }

    private string _search = "";
    public string SearchText { get => _search; set { if (Set(ref _search, value)) FindingsView.Refresh(); } }

    private bool Matches(FindingVm f)
    {
        var s = f.Model.Severity;
        var sevOk = SeverityFilter switch
        {
            "Problems" => s <= Severity.Warning,
            "Critical" => s == Severity.Critical,
            "Warning" => s == Severity.Warning,
            "Info" => s == Severity.Info,
            "Good" => s == Severity.Good,
            _ => true,
        };
        if (!sevOk) return false;
        if (SelectedCategory != AllCategories && f.Model.Category != SelectedCategory) return false;
        if (string.IsNullOrWhiteSpace(SearchText)) return true;
        var q = SearchText.Trim();
        return f.Title.Contains(q, StringComparison.OrdinalIgnoreCase) || f.Detail.Contains(q, StringComparison.OrdinalIgnoreCase)
               || f.EvidenceText.Contains(q, StringComparison.OrdinalIgnoreCase);
    }

    public void Load(ScanResult r, ISet<string>? newKeys = null)
    {
        Findings.Clear();
        foreach (var f in r.Findings)
            Findings.Add(new FindingVm(f, newKeys?.Contains(Core.History.ScanHistory.Key(f.Category, f.Title)) == true));
        var keep = SelectedCategory;
        Categories.Clear();
        Categories.Add(AllCategories);
        foreach (var c in r.Findings.Select(f => f.Category).Distinct().OrderBy(c => c)) Categories.Add(c);
        _category = Categories.Contains(keep) ? keep : AllCategories;
        Raise(nameof(SelectedCategory)); // re-sync the chip list after its items were rebuilt
        Logs.Clear();
        foreach (var l in r.Logs) Logs.Add(l);
        Files.Clear();
        foreach (var f in r.ScannedFiles) Files.Add(f);
        // If nothing is wrong, don't greet the user with an empty "Problems" list.
        if (r.Count(Severity.Critical) + r.Count(Severity.Warning) == 0 && SeverityFilter == "Problems") SeverityFilter = "All";
        Result = r;
        FindingsView.Refresh();
        Raise(nameof(VisibleCount));
    }

    public int VisibleCount => FindingsView.Cast<object>().Count();

    // ---- Live monitor ----
    private const int History = 60;
    private readonly Queue<double> _cpuH = new(), _ramH = new(), _diskH = new(), _gpuH = new();

    private string _cpuText = "–", _ramText = "–", _diskText = "–", _netText = "–", _ramDetail = "", _gpuText = "–";
    public string GpuText { get => _gpuText; set => Set(ref _gpuText, value); }
    private double[]? _gpuVals;
    public double[]? GpuValues { get => _gpuVals; set => Set(ref _gpuVals, value); }
    public string CpuText { get => _cpuText; set => Set(ref _cpuText, value); }
    public string RamText { get => _ramText; set => Set(ref _ramText, value); }
    public string RamDetail { get => _ramDetail; set => Set(ref _ramDetail, value); }
    public string DiskText { get => _diskText; set => Set(ref _diskText, value); }
    public string NetText { get => _netText; set => Set(ref _netText, value); }

    private double[]? _cpuVals, _ramVals, _diskVals;
    public double[]? CpuValues { get => _cpuVals; set => Set(ref _cpuVals, value); }
    public double[]? RamValues { get => _ramVals; set => Set(ref _ramVals, value); }
    public double[]? DiskValues { get => _diskVals; set => Set(ref _diskVals, value); }

    private int _liveProblemCount;
    public int LiveProblemCount { get => _liveProblemCount; set { Set(ref _liveProblemCount, value); Raise(nameof(LiveHeader)); Raise(nameof(NoLiveEvents)); } }
    public string LiveHeader => LiveProblemCount > 0 ? $"Live events ({LiveProblemCount} new)" : "Live events";
    public bool NoLiveEvents => LiveEvents.Count == 0;

    public void Apply(LiveSnapshot s)
    {
        Push(_cpuH, s.CpuPercent); Push(_ramH, s.MemoryPercent); Push(_diskH, s.DiskActivePercent);
        CpuText = $"{s.CpuPercent:0}%";
        RamText = $"{s.MemoryPercent:0}%";
        RamDetail = $"{Fmt.Bytes(s.MemoryUsed)} of {Fmt.Bytes(s.MemoryTotal)}";
        DiskText = $"{s.DiskActivePercent:0}%";
        NetText = $"↓ {Fmt.Bytes(s.NetDownBytesPerSec)}/s   ↑ {Fmt.Bytes(s.NetUpBytesPerSec)}/s";
        CpuValues = _cpuH.ToArray(); RamValues = _ramH.ToArray(); DiskValues = _diskH.ToArray();
        Push(_gpuH, s.GpuPercent);
        GpuValues = _gpuH.ToArray();
        GpuText = s.GpuAvailable ? $"{s.GpuPercent:0}%" : "n/a";
        TotalRam = s.MemoryTotal;
        LatestConnections = s.Connections;

        // Update rows in place (keeps the selection and scroll position), add new processes, drop exited ones.
        var seen = new HashSet<int>();
        foreach (var p in s.Processes)
        {
            seen.Add(p.Pid);
            if (!_rows.TryGetValue(p.Pid, out var row) || row.Name != p.Name)
            {
                if (row is not null) Processes.Remove(row);
                row = new ProcessRowVm(p.Pid, p.Name);
                _rows[p.Pid] = row;
                Processes.Add(row);
            }
            row.Update(p);
        }
        foreach (var gone in _rows.Where(kv => !seen.Contains(kv.Key)).ToList())
        {
            Processes.Remove(gone.Value);
            _rows.Remove(gone.Key);
        }
        ProcessCountText = $"{Processes.Count} processes";
        Detail?.RefreshLive();
    }

    // ---- Process table & details ----
    private readonly Dictionary<int, ProcessRowVm> _rows = new();
    public ulong TotalRam { get; private set; }
    public IReadOnlyList<NetConnection> LatestConnections { get; private set; } = Array.Empty<NetConnection>();

    private string _processCountText = "";
    public string ProcessCountText { get => _processCountText; set => Set(ref _processCountText, value); }

    private string _processFilter = "";
    public string ProcessFilter { get => _processFilter; set { if (Set(ref _processFilter, value)) ProcessesView.Refresh(); } }

    private bool MatchesProcess(ProcessRowVm p) =>
        string.IsNullOrWhiteSpace(ProcessFilter) || p.Name.Contains(ProcessFilter.Trim(), StringComparison.OrdinalIgnoreCase)
                                                 || p.Pid.ToString() == ProcessFilter.Trim();

    private ProcessRowVm? _selected;
    public ProcessRowVm? SelectedProcess { get => _selected; set { if (Set(ref _selected, value)) Raise(nameof(NoSelection)); } }
    public bool NoSelection => SelectedProcess is null;

    private ProcessDetailVm? _detail;
    public ProcessDetailVm? Detail { get => _detail; set { Set(ref _detail, value); Raise(nameof(HasDetail)); } }
    public bool HasDetail => Detail is not null;

    private bool _inspecting;
    public bool Inspecting { get => _inspecting; set => Set(ref _inspecting, value); }

    // ---- History ----
    private double[]? _scoreTrend;
    public double[]? ScoreTrend { get => _scoreTrend; set => Set(ref _scoreTrend, value); }
    private string _comparison = "No earlier scans yet.";
    public string ComparisonSummary { get => _comparison; set => Set(ref _comparison, value); }
    private string _comparisonNote = "";
    public string ComparisonNote { get => _comparisonNote; set { Set(ref _comparisonNote, value); Raise(nameof(HasComparisonNote)); } }
    public bool HasComparisonNote => !string.IsNullOrEmpty(ComparisonNote);
    public bool NoChanges => Changes.Count == 0;
    public string HistoryHeader => HistoryRows.Count == 0 ? "History" : $"History ({HistoryRows.Count})";
    private string _trendText = "";
    public string TrendText { get => _trendText; set => Set(ref _trendText, value); }

    public void SetHistory(IReadOnlyList<Core.History.ScanRecord> newestFirst, Core.History.ScanComparison cmp, bool currentElevated)
    {
        HistoryRows.Clear();
        for (int i = 0; i < newestFirst.Count; i++) HistoryRows.Add(new HistoryRowVm(newestFirst[i], i == 0));
        var chronological = newestFirst.Take(60).Reverse().ToList();
        ScoreTrend = chronological.Select(r => (double)r.Score).ToArray();
        TrendText = chronological.Count < 2 ? "Run more scans to see a trend."
            : $"Health score over the last {chronological.Count} scans: {chronological[0].Score} → {chronological[^1].Score}";

        Changes.Clear();
        foreach (var f in cmp.New) Changes.Add(new ChangeVm("NEW", f.Title, f.Category, Look.For(f.Severity)));
        foreach (var f in cmp.Worse) Changes.Add(new ChangeVm("WORSE", f.Title, f.Category, Look.For(f.Severity)));
        foreach (var f in cmp.Resolved) Changes.Add(new ChangeVm("FIXED", f.Title, f.Category, Look.Good));
        ComparisonSummary = cmp.Previous is null ? cmp.Summary : $"Compared with the scan from {cmp.Previous.StartedAt:ddd d MMM HH:mm}. {cmp.Summary}";
        ComparisonNote = cmp.ElevationDiffers(currentElevated)
            ? $"The previous scan ran as {(cmp.Previous!.WasElevated ? "administrator" : "a standard user")}, so some differences may come from that."
            : "";
        Raise(nameof(NoChanges));
        Raise(nameof(HistoryHeader));
    }

    public void Add(LiveEvent e)
    {
        LiveEvents.Insert(0, new LiveEventVm(e));
        while (LiveEvents.Count > 200) LiveEvents.RemoveAt(LiveEvents.Count - 1);
        if (e.Severity <= Severity.Warning) LiveProblemCount++;
        Raise(nameof(NoLiveEvents));
    }

    private static void Push(Queue<double> q, double v) { q.Enqueue(Math.Clamp(v, 0, 100)); while (q.Count > History) q.Dequeue(); }

}
