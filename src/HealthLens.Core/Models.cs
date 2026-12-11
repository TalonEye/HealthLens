using System.Collections.Concurrent;

namespace HealthLens.Core;

/// <summary>How serious a finding is. Lower value = more serious.</summary>
public enum Severity
{
    Critical = 0,
    Warning = 1,
    Info = 2,
    Good = 3,
}

/// <summary>A single thing the scanner wants to tell the user about.</summary>
public sealed class Finding
{
    public required Severity Severity { get; init; }
    public required string Category { get; init; }
    public required string Title { get; init; }
    public required string Detail { get; init; }
    public string? Recommendation { get; init; }
    public string? Source { get; init; }
    public List<string> Evidence { get; init; } = new();

    /// <summary>
    /// Title prefix of another check's finding that this one replaces (it covers the same problem in more detail).
    /// The scan engine drops findings whose title starts with this.
    /// </summary>
    public string? Supersedes { get; init; }

    public override string ToString() => $"[{Severity}] {Category}: {Title}";
}

/// <summary>Per-event-log tally, shown on the "Logs scanned" tab.</summary>
public sealed record LogSourceSummary(string Name, int Critical, int Errors, int Warnings, bool Accessible, string? Note = null)
{
    public int Total => Critical + Errors + Warnings;
}

public sealed class ScanContext
{
    public bool IsElevated { get; init; }
    public TimeSpan LookBack { get; init; } = TimeSpan.FromDays(7);
    public DateTime Since => DateTime.Now - LookBack;
    public ConcurrentBag<LogSourceSummary> LogSummaries { get; } = new();
    public ConcurrentBag<string> ScannedFiles { get; } = new();
}

public sealed record ScanProgress(int Completed, int Total, string CurrentCheck);

public sealed class ScanResult
{
    public required IReadOnlyList<Finding> Findings { get; init; }
    public required IReadOnlyList<LogSourceSummary> Logs { get; init; }
    public required IReadOnlyList<string> ScannedFiles { get; init; }
    public required DateTime StartedAt { get; init; }
    public required TimeSpan Duration { get; init; }
    public required bool WasElevated { get; init; }
    public required string MachineName { get; init; }

    public int Count(Severity s) => Findings.Count(f => f.Severity == s);

    /// <summary>One-line description of event log coverage, e.g. "135 event logs with activity (88 need admin)".</summary>
    public string LogCoverage
    {
        get
        {
            var read = Logs.Count(l => l.Accessible);
            var blocked = Logs.Count - read;
            return $"{read} event logs with activity" + (blocked > 0 ? $" ({blocked} need admin)" : "");
        }
    }

    /// <summary>Simple 0-100 health score derived from findings.</summary>
    public int HealthScore => Math.Clamp(100 - Count(Severity.Critical) * 15 - Count(Severity.Warning) * 4, 0, 100);
}

/// <summary>A diagnostic check. Implementations must be strictly read-only.</summary>
public interface IDiagnosticCheck
{
    string Name { get; }
    string Category { get; }
    IEnumerable<Finding> Run(ScanContext ctx, CancellationToken ct);
}

public static class Categories
{
    public const string Crashes = "Crashes & Stability";
    public const string EventLogs = "Event Logs";
    public const string AppLogs = "Program Logs";
    public const string Storage = "Storage";
    public const string Memory = "Memory";
    public const string Cpu = "CPU & Thermals";
    public const string Graphics = "Graphics & Display";
    public const string Devices = "Devices & Drivers";
    public const string Power = "Power & Battery";
    public const string Network = "Network";
    public const string Updates = "Windows & Updates";
    public const string Security = "Security";
    public const string Performance = "Performance Settings";
    public const string Scanner = "Scanner";
}
