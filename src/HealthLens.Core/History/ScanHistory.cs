using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace HealthLens.Core.History;

/// <summary>A finding as stored in history: just enough to recognise it again in a later scan.</summary>
public sealed record HistoryFinding(string Key, Severity Severity, string Category, string Title);

/// <summary>One past scan, saved as a small JSON file.</summary>
public sealed record ScanRecord(
    DateTime StartedAt,
    double DurationSeconds,
    bool WasElevated,
    int Score,
    int Critical,
    int Warnings,
    int Infos,
    int Goods,
    List<HistoryFinding> Findings);

/// <summary>What changed between two scans. Only problems (critical/warning) are compared.</summary>
public sealed record ScanComparison(
    ScanRecord? Previous,
    IReadOnlyList<HistoryFinding> New,
    IReadOnlyList<HistoryFinding> Resolved,
    IReadOnlyList<HistoryFinding> Worse)
{
    public bool HasPrevious => Previous is not null;
    public bool ElevationDiffers(bool currentElevated) => Previous is not null && Previous.WasElevated != currentElevated;

    public string Summary =>
        Previous is null ? "First scan: nothing to compare with yet."
        : New.Count + Resolved.Count + Worse.Count == 0 ? "No change since the last scan."
        : string.Join(", ", new[]
          {
              New.Count > 0 ? $"{New.Count} new" : null,
              Worse.Count > 0 ? $"{Worse.Count} worse" : null,
              Resolved.Count > 0 ? $"{Resolved.Count} fixed" : null,
          }.Where(s => s is not null)) + " since the last scan.";
}

/// <summary>
/// Keeps a history of scans in HealthLens' own folder (%LOCALAPPDATA%\HealthLens\History) so results can be
/// compared over time. This is the only place HealthLens writes, apart from reports the user saves.
/// </summary>
public sealed class ScanHistory
{
    public const int MaxScans = 100;
    public string Folder { get; }

    private static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        Converters = { new JsonStringEnumConverter() },
    };

    public ScanHistory(string? folder = null) =>
        Folder = folder ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "HealthLens", "History");

    /// <summary>
    /// A stable identity for a finding across scans: its category plus its title with numbers removed, so
    /// "crashed 12 times" and "crashed 14 times" are the same problem.
    /// </summary>
    public static string Key(string category, string title) =>
        category + "|" + Regex.Replace(title, @"\d[\d,.:]*", "#").Trim();

    public static ScanRecord ToRecord(ScanResult r) => new(
        r.StartedAt, Math.Round(r.Duration.TotalSeconds, 1), r.WasElevated, r.HealthScore,
        r.Count(Severity.Critical), r.Count(Severity.Warning), r.Count(Severity.Info), r.Count(Severity.Good),
        r.Findings.Select(f => new HistoryFinding(Key(f.Category, f.Title), f.Severity, f.Category, f.Title)).ToList());

    /// <summary>All saved scans, newest first. Unreadable files are skipped.</summary>
    public List<ScanRecord> Load()
    {
        var list = new List<ScanRecord>();
        if (!Directory.Exists(Folder)) return list;
        foreach (var file in Directory.EnumerateFiles(Folder, "scan-*.json"))
        {
            try
            {
                var rec = JsonSerializer.Deserialize<ScanRecord>(File.ReadAllText(file), Json);
                if (rec is not null) list.Add(rec);
            }
            catch { /* corrupt or partial file: ignore */ }
        }
        return list.OrderByDescending(r => r.StartedAt).ToList();
    }

    /// <summary>Saves a scan and trims the history to the newest <see cref="MaxScans"/> files.</summary>
    public ScanRecord Save(ScanResult result)
    {
        var rec = ToRecord(result);
        Directory.CreateDirectory(Folder);
        var path = Path.Combine(Folder, $"scan-{rec.StartedAt:yyyyMMdd-HHmmss}.json");
        var tmp = path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(rec, Json));
        File.Move(tmp, path, overwrite: true);

        foreach (var old in new DirectoryInfo(Folder).GetFiles("scan-*.json").OrderByDescending(f => f.Name).Skip(MaxScans))
        {
            try { old.Delete(); } catch { }
        }
        return rec;
    }

    /// <summary>Compares a scan with an earlier one. Scanner notes (e.g. "needs admin") are ignored.</summary>
    public static ScanComparison Compare(ScanRecord current, ScanRecord? previous)
    {
        if (previous is null) return new ScanComparison(null, Array.Empty<HistoryFinding>(), Array.Empty<HistoryFinding>(), Array.Empty<HistoryFinding>());

        static Dictionary<string, HistoryFinding> Problems(ScanRecord r) => r.Findings
            .Where(f => f.Severity <= Severity.Warning && f.Category != Categories.Scanner)
            .GroupBy(f => f.Key).ToDictionary(g => g.Key, g => g.OrderBy(f => f.Severity).First());

        var now = Problems(current);
        var before = Problems(previous);
        var added = now.Values.Where(f => !before.ContainsKey(f.Key)).OrderBy(f => f.Severity).ThenBy(f => f.Title).ToList();
        var fixedOnes = before.Values.Where(f => !now.ContainsKey(f.Key)).OrderBy(f => f.Severity).ThenBy(f => f.Title).ToList();
        var worse = now.Values.Where(f => before.TryGetValue(f.Key, out var b) && f.Severity < b.Severity).ToList();
        return new ScanComparison(previous, added, fixedOnes, worse);
    }
}
