using System.Diagnostics.Eventing.Reader;
using HealthLens.Core.Knowledge;
using HealthLens.Core.Util;

namespace HealthLens.Core.Checks;

internal sealed record EventSample(string Provider, int Id, byte Level, DateTime Time, string LogName, string Description, string? Key, string? Module);

internal static class EventReading
{
    public static string TimeFilter(TimeSpan lookBack, string levels = "Level=1 or Level=2 or Level=3")
        => $"*[System[({levels}) and TimeCreated[timediff(@SystemTime) <= {(long)lookBack.TotalMilliseconds}]]]";

    public static IEnumerable<EventRecord> Read(string logName, string xpath, int max, CancellationToken ct)
    {
        var q = new EventLogQuery(logName, PathType.LogName, xpath) { ReverseDirection = true };
        using var reader = new EventLogReader(q);
        int n = 0;
        while (n < max && !ct.IsCancellationRequested)
        {
            EventRecord? r;
            try { r = reader.ReadEvent(); } catch (EventLogException) { yield break; }
            if (r is null) yield break;
            n++;
            yield return r;
        }
    }

    public static string SafeDescription(EventRecord r, int maxLen = 300)
    {
        string? d = null;
        try { d = r.FormatDescription(); } catch { }
        if (string.IsNullOrWhiteSpace(d))
        {
            try { d = string.Join(" | ", r.Properties.Select(p => p.Value).Where(v => v is not null and not byte[]).Select(v => v!.ToString()).Where(s => !string.IsNullOrWhiteSpace(s)).Take(6)); }
            catch { d = ""; }
        }
        return Clean(d, maxLen);
    }

    public static string Clean(string? d, int maxLen)
    {
        d = (d ?? "").Replace("\r", " ").Replace("\n", " ").Replace("\t", " ").Trim();
        while (d.Contains("  ")) d = d.Replace("  ", " ");
        return d.Length > maxLen ? d[..maxLen] + "…" : d;
    }

    public static string Prop(EventRecord r, int i)
    {
        try { return r.Properties.Count > i ? r.Properties[i].Value?.ToString() ?? "" : ""; } catch { return ""; }
    }
}

/// <summary>
/// Deep analysis of the System and Application logs: translates known events into plain English,
/// groups app crashes by program, and summarises unknown errors.
/// </summary>
public sealed class CoreEventLogCheck : IDiagnosticCheck
{
    public string Name => "System & Application event logs";
    public string Category => Categories.EventLogs;

    public IEnumerable<Finding> Run(ScanContext ctx, CancellationToken ct)
    {
        var findings = new List<Finding>();
        var samples = new List<EventSample>();
        // Formatting messages is the slow part, so only format the first few of each group.
        var formatted = new Dictionary<(string, int, string?), int>();

        foreach (var log in new[] { "System", "Application" })
        {
            foreach (var r in EventReading.Read(log, EventReading.TimeFilter(ctx.LookBack), 30000, ct))
            {
                using (r)
                {
                    var level = r.Level ?? 4;
                    var provider = r.ProviderName ?? "?";
                    if (EventKnowledgeBase.IsIgnored(provider, r.Id)) continue;

                    // Warnings are only interesting when we know what they mean.
                    var known = EventKnowledgeBase.Lookup(provider, r.Id);
                    if (level == 3 && known is null) continue;

                    string? key = null, module = null;
                    if (provider == "Application Error" && r.Id == 1000) { key = EventReading.Prop(r, 0); module = EventReading.Prop(r, 3); }
                    else if (provider == "Application Hang" && r.Id == 1002) key = EventReading.Prop(r, 0);
                    else if (provider == "Service Control Manager") key = EventReading.Prop(r, 0);

                    var gk = (provider, r.Id, key);
                    formatted.TryGetValue(gk, out var seen);
                    var desc = seen < 5 ? EventReading.SafeDescription(r) : "";
                    formatted[gk] = seen + 1;

                    samples.Add(new EventSample(provider, r.Id, level, r.TimeCreated ?? DateTime.MinValue, log, desc, key, module));
                }
            }
        }

        // ---- Known events → one finding per (provider,id) ----
        var knownGroups = samples
            .Where(s => !(s.Provider == "Application Error" || s.Provider == "Application Hang"))
            .Select(s => (s, k: EventKnowledgeBase.Lookup(s.Provider, s.Id)))
            .Where(x => x.k is not null)
            .GroupBy(x => (EventKnowledgeBase.Normalize(x.s.Provider), x.s.Id));

        foreach (var g in knownGroups)
        {
            var k = g.First().k!;
            var list = g.Select(x => x.s).OrderByDescending(s => s.Time).ToList();
            var sev = k.Severity;
            // A single corrected WHEA error or a single TDR is less alarming than a pattern.
            if (sev == Severity.Warning && list.Count == 1 && k.Category is Categories.Cpu or Categories.Graphics or Categories.Devices) sev = Severity.Info;

            var f = new Finding
            {
                Severity = sev,
                Category = k.Category,
                Title = $"{k.Title} ({Fmt.Plural(list.Count, "time")} in {ctx.LookBack.TotalDays:0} days)",
                Detail = k.Explanation + $" Most recent: {list[0].Time:yyyy-MM-dd HH:mm} ({Fmt.Ago(list[0].Time)}).",
                Recommendation = k.Recommendation,
                Source = $"{list[0].LogName} log · {list[0].Provider} · Event {list[0].Id}",
            };
            foreach (var s in list.Where(s => s.Description.Length > 0).DistinctBy(s => s.Key ?? s.Time.ToString("O")).Take(5))
            {
                var label = s.Key is { Length: > 0 } ? $"[{s.Key}] " : "";
                f.Evidence.Add($"{s.Time:yyyy-MM-dd HH:mm}  {label}{s.Description}");
            }
            findings.Add(f);
        }

        // ---- Application crashes / hangs grouped by program ----
        foreach (var (provider, id, verb) in new[] { ("Application Error", 1000, "crashed"), ("Application Hang", 1002, "stopped responding") })
        {
            var byApp = samples.Where(s => s.Provider == provider && s.Id == id && !string.IsNullOrEmpty(s.Key))
                               .GroupBy(s => s.Key!, StringComparer.OrdinalIgnoreCase)
                               .OrderByDescending(g => g.Count());
            foreach (var g in byApp)
            {
                var n = g.Count();
                var latest = g.Max(s => s.Time);
                var module = g.Select(s => s.Module).FirstOrDefault(m => !string.IsNullOrEmpty(m));
                var f = new Finding
                {
                    Severity = n >= 5 ? Severity.Warning : Severity.Info,
                    Category = Categories.Crashes,
                    Title = $"{g.Key} {verb} {Fmt.Plural(n, "time")}",
                    Detail = $"'{g.Key}' {verb} {Fmt.Plural(n, "time")} in the last {ctx.LookBack.TotalDays:0} days, most recently {Fmt.Ago(latest)}."
                             + (string.IsNullOrEmpty(module) ? "" : $" The faulting module was '{module}'."),
                    Recommendation = CrashAdvice(module),
                    Source = $"Application log · {provider} · Event {id}",
                };
                foreach (var s in g.Where(s => s.Description.Length > 0).OrderByDescending(s => s.Time).Take(3))
                    f.Evidence.Add($"{s.Time:yyyy-MM-dd HH:mm}  {EventReading.Clean(s.Description, 220)}");
                findings.Add(f);
            }
        }

        // ---- Unknown errors: summarise the noisiest ones ----
        var unknown = samples
            .Where(s => s.Level <= 2 && EventKnowledgeBase.Lookup(s.Provider, s.Id) is null
                        && s.Provider is not ("Application Error" or "Application Hang"))
            .GroupBy(s => (s.Provider, s.Id))
            .OrderByDescending(g => g.Count())
            .ToList();

        foreach (var g in unknown.Where(g => g.Any(s => s.Level == 1)).Take(10))
        {
            var latest = g.OrderByDescending(s => s.Time).First();
            findings.Add(new Finding
            {
                Severity = Severity.Warning,
                Category = Categories.EventLogs,
                Title = $"Critical event: {g.Key.Provider} #{g.Key.Id} ({Fmt.Plural(g.Count(), "time")})",
                Detail = $"Windows logged a critical-level event from '{g.Key.Provider}'. Most recent {Fmt.Ago(latest.Time)}.",
                Recommendation = "Search the provider name and event ID online for specifics.",
                Source = $"{latest.LogName} log · {g.Key.Provider} · Event {g.Key.Id}",
                Evidence = { $"{latest.Time:yyyy-MM-dd HH:mm}  {g.FirstOrDefault(s => s.Description.Length > 0)?.Description}" },
            });
        }

        var errorGroups = unknown.Where(g => g.All(s => s.Level == 2)).ToList();
        if (errorGroups.Count > 0)
        {
            var f = new Finding
            {
                Severity = Severity.Info,
                Category = Categories.EventLogs,
                Title = $"{Fmt.Plural(errorGroups.Sum(g => g.Count()), "other error")} from {Fmt.Plural(errorGroups.Count, "source")}",
                Detail = "These errors aren't in the built-in knowledge base. Most Windows PCs log some background errors that are harmless. Only look into them if they match a problem you're seeing. The top sources are listed below.",
                Recommendation = "Search the provider name and event ID online if one lines up with a problem you're having.",
                Source = "System & Application logs",
            };
            foreach (var g in errorGroups.Take(12))
            {
                var desc = g.FirstOrDefault(s => s.Description.Length > 0)?.Description ?? "";
                f.Evidence.Add($"{g.Count(),4}×  {g.Key.Provider} #{g.Key.Id}: {EventReading.Clean(desc, 160)}");
            }
            findings.Add(f);
        }

        // ---- Security log: failed sign-ins (admin only) ----
        if (ctx.IsElevated) findings.AddRange(FailedLogons(ctx, ct));

        if (!findings.Any(f => f.Severity <= Severity.Warning))
            findings.Add(new Finding
            {
                Severity = Severity.Good, Category = Categories.EventLogs,
                Title = "No serious problems in the System and Application logs",
                Detail = $"No crashes, hardware errors or known-serious events in the last {ctx.LookBack.TotalDays:0} days.",
            });
        return findings;
    }

    private static string CrashAdvice(string? module)
    {
        if (string.IsNullOrEmpty(module)) return "Update or reinstall this program. If many different programs crash, suspect RAM or system instability.";
        var m = module.ToLowerInvariant();
        if (m.StartsWith("nv") || m.StartsWith("ati") || m.StartsWith("amd") || m.StartsWith("ig"))
            return "The crash happened inside a graphics driver module. Update or clean-install your GPU driver.";
        if (m is "ntdll.dll" or "kernelbase.dll" or "ucrtbase.dll")
            return "Crashes in this Windows module are generic. Update or reinstall the program. If many different apps crash, test your RAM and remove any overclock.";
        return $"Update or reinstall this program. '{module}' may belong to the program itself or to an add-on/overlay injected into it.";
    }

    private static IEnumerable<Finding> FailedLogons(ScanContext ctx, CancellationToken ct)
    {
        var groups = new Dictionary<string, int>();
        int total = 0;
        try
        {
            foreach (var r in EventReading.Read("Security",
                         $"*[System[(EventID=4625) and TimeCreated[timediff(@SystemTime) <= {(long)ctx.LookBack.TotalMilliseconds}]]]", 5000, ct))
            {
                using (r)
                {
                    total++;
                    var k = $"account '{EventReading.Prop(r, 5)}' from '{EventReading.Prop(r, 19)}'";
                    groups[k] = groups.GetValueOrDefault(k) + 1;
                }
            }
        }
        catch { yield break; }

        if (total < 10) yield break;
        var f = new Finding
        {
            Severity = total >= 100 ? Severity.Warning : Severity.Info,
            Category = Categories.Security,
            Title = $"{total} failed sign-in attempts",
            Detail = "Windows recorded failed logon attempts. A handful usually means mistyped passwords. Hundreds can mean something is trying to guess passwords (e.g. via Remote Desktop or file sharing).",
            Recommendation = "If you didn't cause these, check that Remote Desktop isn't exposed to the internet and that all accounts have strong passwords.",
            Source = "Security log · Event 4625",
        };
        foreach (var kv in groups.OrderByDescending(x => x.Value).Take(5)) f.Evidence.Add($"{kv.Value,4}× {kv.Key}");
        yield return f;
    }
}

/// <summary>
/// Walks every event log channel on the machine (typically 1,000+) and tallies
/// critical/error/warning counts, so the user can see where problems are being logged.
/// </summary>
public sealed class AllEventLogsCheck : IDiagnosticCheck
{
    public string Name => "All event log channels";
    public string Category => Categories.EventLogs;

    private static readonly HashSet<string> Core = new(StringComparer.OrdinalIgnoreCase) { "System", "Application", "Security" };

    /// <summary>Channels that log errors constantly on healthy PCs; still tallied, just not highlighted.</summary>
    private static readonly HashSet<string> Noisy = new(StringComparer.OrdinalIgnoreCase)
    {
        "Microsoft-Windows-Kernel-EventTracing/Admin", "Microsoft-Windows-WMI-Activity/Operational",
        "Microsoft-Windows-Security-LessPrivilegedAppContainer/Operational", "Microsoft-Windows-CloudStore/Operational",
        "Microsoft-Windows-Store/Operational", "Microsoft-Windows-AppModel-Runtime/Admin", "Microsoft-Windows-WinRM/Operational",
        "Microsoft-Windows-AAD/Operational", "Microsoft-Windows-User Device Registration/Admin", "Microsoft-Windows-AppReadiness/Admin",
        "Microsoft-Windows-StateRepository/Operational", "Microsoft-Windows-DeviceSetupManager/Admin",
    };

    public IEnumerable<Finding> Run(ScanContext ctx, CancellationToken ct)
    {
        var session = EventLogSession.GlobalSession;
        var names = session.GetLogNames().ToList();
        int skippedEmpty = 0, denied = 0;
        var xpath = EventReading.TimeFilter(ctx.LookBack);

        Parallel.ForEach(names, new ParallelOptions { MaxDegreeOfParallelism = 8, CancellationToken = ct }, name =>
        {
            try
            {
                var info = session.GetLogInformation(name, PathType.LogName);
                if ((info.RecordCount ?? 0) == 0) { Interlocked.Increment(ref skippedEmpty); return; }

                int c = 0, e = 0, w = 0;
                foreach (var r in EventReading.Read(name, xpath, 5000, ct))
                {
                    switch (r.Level) { case 1: c++; break; case 2: e++; break; case 3: w++; break; }
                    r.Dispose();
                }
                ctx.LogSummaries.Add(new LogSourceSummary(name, c, e, w, true));
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException ||
                                       (ex is EventLogException && ex.Message.Contains("denied", StringComparison.OrdinalIgnoreCase)))
            {
                Interlocked.Increment(ref denied);
                ctx.LogSummaries.Add(new LogSourceSummary(name, 0, 0, 0, false, "Needs administrator"));
            }
            catch
            {
                // Analytic/debug channels can't be queried while enabled; disabled logs land here too.
                Interlocked.Increment(ref skippedEmpty);
            }
        });

        var withData = ctx.LogSummaries.Where(l => l.Accessible).ToList();
        var findings = new List<Finding>
        {
            new()
            {
                Severity = Severity.Good, Category = Categories.EventLogs,
                Title = $"Scanned {names.Count} event log channels",
                Detail = $"{withData.Count} channels had events, {skippedEmpty} were empty or disabled" +
                         (denied > 0 ? $", and {denied} need administrator rights to read." : ".") +
                         " See the 'Logs scanned' tab for the full breakdown.",
                Source = "Windows Event Log service",
            }
        };

        var noisy = withData.Where(l => !Core.Contains(l.Name) && !Noisy.Contains(l.Name) && l.Critical + l.Errors > 0)
                            .OrderByDescending(l => l.Critical * 10 + l.Errors).Take(10).ToList();
        if (noisy.Count > 0)
        {
            var f = new Finding
            {
                Severity = Severity.Info, Category = Categories.EventLogs,
                Title = "Other logs with the most errors",
                Detail = "These specialised logs recorded errors. Most of them are background noise, but they can help narrow down a specific problem (for example, a Bluetooth or printing issue).",
                Recommendation = "Open Event Viewer > Applications and Services Logs to read a specific channel.",
                Source = "Applications and Services Logs",
            };
            foreach (var l in noisy) f.Evidence.Add($"{l.Critical,3} critical  {l.Errors,5} errors   {l.Name}");
            findings.Add(f);
        }
        return findings;
    }
}
