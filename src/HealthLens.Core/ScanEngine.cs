using HealthLens.Core.Checks;
using HealthLens.Core.Util;

namespace HealthLens.Core;

/// <summary>Runs all diagnostic checks (in parallel) and gathers the results. Read-only by design.</summary>
public sealed class ScanEngine
{
    public IReadOnlyList<IDiagnosticCheck> Checks { get; }
    public TimeSpan LookBack { get; init; } = TimeSpan.FromDays(7);
    public TimeSpan PerCheckTimeout { get; init; } = TimeSpan.FromSeconds(120);

    public ScanEngine(IEnumerable<IDiagnosticCheck>? checks = null) => Checks = (checks ?? DefaultChecks()).ToList();

    public static IEnumerable<IDiagnosticCheck> DefaultChecks() => new IDiagnosticCheck[]
    {
        new CoreEventLogCheck(),
        new AllEventLogsCheck(),
        new ProgramLogsCheck(),      // slowest (walks AppData/ProgramData), so it starts early
        new CrashArtifactsCheck(),
        new DriverInstallLogCheck(),
        new UpdateHistoryLogCheck(),
        new ServicingLogsCheck(),
        new StabilityIndexCheck(),
        new StorageCheck(),
        new MemoryCheck(),
        new PageFileCheck(),
        new CpuCheck(),
        new GraphicsCheck(),
        new DeviceManagerCheck(),
        new FailedServicesCheck(),
        new BatteryCheck(),
        new PowerPlanCheck(),
        new NetworkCheck(),
        new WindowsUpdateCheck(),
        new SecurityCheck(),
        new UptimeCheck(),
        new StartupProgramsCheck(),
        new GamingSettingsCheck(),
    };

    public async Task<ScanResult> RunAsync(IProgress<ScanProgress>? progress = null, CancellationToken ct = default)
    {
        var started = DateTime.Now;
        var ctx = new ScanContext { IsElevated = Env.IsElevated(), LookBack = LookBack };
        var all = new List<Finding>();
        var gate = new SemaphoreSlim(4);
        int done = 0;
        var sync = new object();

        progress?.Report(new ScanProgress(0, Checks.Count, "Starting…"));

        var tasks = Checks.Select(async check =>
        {
            await gate.WaitAsync(ct);
            try
            {
                var work = Task.Run(() => check.Run(ctx, ct).ToList(), ct);
                var finished = await Task.WhenAny(work, Task.Delay(PerCheckTimeout, ct));
                List<Finding> results = finished == work
                    ? await work
                    : new() { Failure(check, "it took too long and was skipped") };
                lock (sync) all.AddRange(results);
            }
            catch (OperationCanceledException) { throw; }
            catch (Exception ex)
            {
                lock (sync) all.Add(Failure(check, ex.GetBaseException().Message));
            }
            finally
            {
                gate.Release();
                var n = Interlocked.Increment(ref done);
                progress?.Report(new ScanProgress(n, Checks.Count, check.Name));
            }
        }).ToList();

        await Task.WhenAll(tasks);

        foreach (var prefix in all.Where(f => f.Supersedes is not null).Select(f => f.Supersedes!).Distinct().ToList())
            all.RemoveAll(f => f.Supersedes is null && f.Title.StartsWith(prefix, StringComparison.OrdinalIgnoreCase));

        if (!ctx.IsElevated)
            all.Add(new Finding
            {
                Severity = Severity.Info, Category = Categories.Scanner,
                Title = "Scan ran without administrator rights",
                Detail = "Some sources (Security log, crash dumps, SMART drive data, temperature sensors) can only be read by an administrator, so those parts of the scan were limited.",
                Recommendation = "Use 'Restart as administrator' for the most complete results. HealthLens still only reads data and changes nothing.",
            });

        return new ScanResult
        {
            Findings = all.OrderBy(f => f.Severity).ThenBy(f => f.Category).ThenBy(f => f.Title).ToList(),
            Logs = ctx.LogSummaries.OrderByDescending(l => l.Critical).ThenByDescending(l => l.Errors).ThenBy(l => l.Name).ToList(),
            ScannedFiles = ctx.ScannedFiles.Distinct().OrderBy(f => f).ToList(),
            StartedAt = started,
            Duration = DateTime.Now - started,
            WasElevated = ctx.IsElevated,
            MachineName = Environment.MachineName,
        };
    }

    private static Finding Failure(IDiagnosticCheck c, string why) => new()
    {
        Severity = Severity.Info, Category = Categories.Scanner,
        Title = $"Check '{c.Name}' couldn't complete",
        Detail = $"This check didn't finish because {why}. Other results are unaffected.",
    };
}
