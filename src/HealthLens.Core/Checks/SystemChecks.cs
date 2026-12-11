using System.Globalization;
using HealthLens.Core.Util;
using Microsoft.Win32;

namespace HealthLens.Core.Checks;

/// <summary>Windows version support status, last update, pending reboot, update service.</summary>
public sealed class WindowsUpdateCheck : IDiagnosticCheck
{
    public string Name => "Windows version & updates";
    public string Category => Categories.Updates;

    // Home/Pro end-of-servicing dates by build number.
    private static readonly (int Build, string Name, DateTime End)[] Servicing =
    {
        (19045, "Windows 10", new DateTime(2025, 10, 14)),
        (22000, "Windows 11 21H2", new DateTime(2023, 10, 10)),
        (22621, "Windows 11 22H2", new DateTime(2024, 10, 8)),
        (22631, "Windows 11 23H2", new DateTime(2025, 11, 11)),
        (26100, "Windows 11 24H2", new DateTime(2026, 10, 13)),
        (26200, "Windows 11 25H2", new DateTime(2027, 10, 12)),
    };

    public IEnumerable<Finding> Run(ScanContext ctx, CancellationToken ct)
    {
        var findings = new List<Finding>();
        const string cv = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
        var build = int.TryParse(Reg.Get(RegistryHive.LocalMachine, cv, "CurrentBuildNumber") as string, out var b) ? b : Environment.OSVersion.Version.Build;
        var display = Reg.Get(RegistryHive.LocalMachine, cv, "DisplayVersion") as string ?? "";
        var edition = Reg.Get(RegistryHive.LocalMachine, cv, "EditionID") as string ?? "";
        var ubr = Reg.GetInt(RegistryHive.LocalMachine, cv, "UBR") ?? 0;
        var product = build >= 22000 ? "Windows 11" : "Windows 10";
        var versionText = $"{product} {edition} {display} (build {build}.{ubr})".Replace("  ", " ");

        // Support status: find the servicing entry for this build (Windows 10 = anything below 22000).
        // Builds newer than the table (e.g. Insider builds) are treated as supported.
        var entry = build < 22000 ? Servicing[0] : Servicing.FirstOrDefault(s => s.Build == build);
        var enterprise = edition.Contains("Enterprise", StringComparison.OrdinalIgnoreCase) || edition.Contains("Education", StringComparison.OrdinalIgnoreCase);
        if (entry.Name is not null && DateTime.Now > entry.End)
            findings.Add(new Finding
            {
                Severity = Severity.Warning, Category = Categories.Updates,
                Title = $"{entry.Name} is out of support",
                Detail = $"You are running {versionText}. Home and Pro editions of this version stopped receiving security updates on {entry.End:MMMM d, yyyy}." +
                         (enterprise ? " (Enterprise/Education editions get extra time, so check your organisation's policy.)" : ""),
                Recommendation = build < 22000
                    ? "Upgrade to Windows 11 if your PC supports it, or enrol in Extended Security Updates."
                    : "Install the latest feature update from Settings > Windows Update. It's free.",
                Source = @"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            });

        // Last installed update.
        DateTime? last = null;
        foreach (var q in Wmi.TryQuery("SELECT HotFixID, InstalledOn FROM Win32_QuickFixEngineering") ?? new())
        {
            var s = q.Str("InstalledOn");
            if (DateTime.TryParse(s, CultureInfo.InvariantCulture, DateTimeStyles.None, out var d) ||
                DateTime.TryParse(s, CultureInfo.CurrentCulture, DateTimeStyles.None, out d))
                if (d <= DateTime.Now.AddDays(1) && (last is null || d > last)) last = d;
        }
        if (last is { } l && (DateTime.Now - l).TotalDays > 60)
            findings.Add(new Finding
            {
                Severity = (DateTime.Now - l).TotalDays > 120 ? Severity.Critical : Severity.Warning, Category = Categories.Updates,
                Title = $"No Windows updates installed for {(int)(DateTime.Now - l).TotalDays} days",
                Detail = $"The most recent update was installed on {l:yyyy-MM-dd}. Windows normally installs security updates every month.",
                Recommendation = "Open Settings > Windows Update and click 'Check for updates'. If updates keep failing, see any Windows Update findings above.",
                Source = "Win32_QuickFixEngineering",
            });

        // Pending reboot.
        var reasons = new List<string>();
        if (Reg.KeyExists(RegistryHive.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending")) reasons.Add("Component servicing (updates) is waiting for a restart");
        if (Reg.KeyExists(RegistryHive.LocalMachine, @"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired")) reasons.Add("Windows Update requires a restart");
        if (reasons.Count > 0)
            findings.Add(new Finding
            {
                Severity = Severity.Warning, Category = Categories.Updates,
                Title = "A restart is pending to finish installing updates",
                Detail = "Updates were installed but won't take effect until you restart. Until then, some fixes and security patches are not active.",
                Recommendation = "Save your work and restart (use Restart, not Shut down, because Fast Startup can skip finishing updates).",
                Evidence = reasons, Source = "Registry reboot flags",
            });

        // Windows Update service disabled.
        var wu = Wmi.TryQuery("SELECT StartMode FROM Win32_Service WHERE Name='wuauserv'")?.FirstOrDefault();
        if (wu is not null && wu.Str("StartMode") == "Disabled")
            findings.Add(new Finding
            {
                Severity = Severity.Critical, Category = Categories.Updates,
                Title = "Windows Update service is disabled",
                Detail = "The Windows Update service has been disabled, often by a 'debloat' or 'optimiser' tool. This PC will not get security fixes.",
                Recommendation = "Set the 'Windows Update' service back to Manual in services.msc.",
                Source = "Win32_Service wuauserv",
            });

        if (!findings.Any(f => f.Severity <= Severity.Warning))
            findings.Add(new Finding
            {
                Severity = Severity.Good, Category = Categories.Updates,
                Title = "Windows is up to date and supported",
                Detail = versionText + (last is { } ll ? $", last update installed {ll:yyyy-MM-dd}." : "."),
            });
        return findings;
    }
}

/// <summary>Windows' own Reliability Monitor score.</summary>
public sealed class StabilityIndexCheck : IDiagnosticCheck
{
    public string Name => "Reliability index";
    public string Category => Categories.Crashes;

    public IEnumerable<Finding> Run(ScanContext ctx, CancellationToken ct)
    {
        var rows = Wmi.TryQuery("SELECT SystemStabilityIndex, TimeGenerated FROM Win32_ReliabilityStabilityMetrics", timeoutSeconds: 45);
        var latest = rows?.Select(r => (Idx: r.Get<double>("SystemStabilityIndex"), Time: r.CimDate("TimeGenerated")))
                          .Where(r => r.Time.HasValue).OrderByDescending(r => r.Time).FirstOrDefault();
        if (latest is null || latest.Value.Time is null) return Array.Empty<Finding>();
        var idx = latest.Value.Idx;
        return new[]
        {
            new Finding
            {
                Severity = idx < 3 ? Severity.Warning : idx < 7 ? Severity.Info : Severity.Good,
                Category = Categories.Crashes,
                Title = $"Windows Reliability score: {idx:0.0} / 10",
                Detail = "Windows' Reliability Monitor scores system stability from 1 to 10 based on recent app crashes, Windows failures and failed updates. 10 means no recent problems.",
                Recommendation = idx < 7 ? "Type 'reliability' in the Start menu to open Reliability Monitor and see the day-by-day timeline of failures." : null,
                Source = "Win32_ReliabilityStabilityMetrics",
            }
        };
    }
}

/// <summary>Long uptime, Fast Startup.</summary>
public sealed class UptimeCheck : IDiagnosticCheck
{
    public string Name => "Uptime";
    public string Category => Categories.Performance;

    public IEnumerable<Finding> Run(ScanContext ctx, CancellationToken ct)
    {
        var up = TimeSpan.FromMilliseconds(Environment.TickCount64);
        var fastStartup = Reg.GetInt(RegistryHive.LocalMachine, @"SYSTEM\CurrentControlSet\Control\Session Manager\Power", "HiberbootEnabled") == 1;
        if (up.TotalDays < 7) return Array.Empty<Finding>();
        return new[]
        {
            new Finding
            {
                Severity = up.TotalDays > 30 ? Severity.Warning : Severity.Info,
                Category = Categories.Performance,
                Title = $"PC hasn't been restarted in {(int)up.TotalDays} days",
                Detail = "Long uptimes let memory leaks, stuck drivers and pending updates pile up." +
                         (fastStartup ? " Fast Startup is enabled, so 'Shut down' does not fully reset Windows. Only 'Restart' does." : ""),
                Recommendation = "Use Start > Power > Restart (not Shut down) every week or so.",
                Source = "System uptime",
            }
        };
    }
}

/// <summary>Active power plan / power mode.</summary>
public sealed class PowerPlanCheck : IDiagnosticCheck
{
    public string Name => "Power plan";
    public string Category => Categories.Power;

    private const string Schemes = @"SYSTEM\CurrentControlSet\Control\Power\User\PowerSchemes";

    public IEnumerable<Finding> Run(ScanContext ctx, CancellationToken ct)
    {
        var active = (Reg.Get(RegistryHive.LocalMachine, Schemes, "ActivePowerScheme") as string)?.ToLowerInvariant();
        if (active is null) return Array.Empty<Finding>();
        var name = FriendlyName(active);
        var portable = Env.IsPortable;
        var findings = new List<Finding>();

        if (active == "a1841308-3541-4fab-bc81-f71556f20b4a")
            findings.Add(new Finding
            {
                Severity = portable ? Severity.Info : Severity.Warning, Category = Categories.Power,
                Title = "'Power saver' plan is active",
                Detail = "The Power saver plan caps CPU speed and dims the display. " +
                         (portable ? "That's fine on battery, but it slows the PC down when plugged in." : "On a desktop this just makes the PC slower for no benefit."),
                Recommendation = "Settings > System > Power > Power mode: choose 'Balanced' or 'Best performance'.",
                Source = $@"HKLM\{Schemes}\ActivePowerScheme",
            });

        var overlay = (Reg.Get(RegistryHive.LocalMachine, Schemes, "ActiveOverlayAcPowerScheme") as string)?.ToLowerInvariant();
        if (overlay == "961cc777-2547-4f9d-8174-7d86181b8a7a")
            findings.Add(new Finding
            {
                Severity = Severity.Info, Category = Categories.Power,
                Title = "Power mode is 'Best power efficiency' while plugged in",
                Detail = "While connected to power, Windows is set to favour efficiency over speed.",
                Recommendation = "Settings > System > Power > Power mode (Plugged in): 'Balanced' or 'Best performance'.",
                Source = $@"HKLM\{Schemes}\ActiveOverlayAcPowerScheme",
            });

        if (findings.Count == 0)
            findings.Add(new Finding { Severity = Severity.Good, Category = Categories.Power, Title = $"Power plan: {name}", Detail = "The active power plan doesn't limit performance." });
        return findings;
    }

    private static string FriendlyName(string guid)
    {
        var raw = Reg.Get(RegistryHive.LocalMachine, $@"{Schemes}\{guid}", "FriendlyName") as string;
        if (string.IsNullOrEmpty(raw)) return guid switch
        {
            "381b4222-f694-41f0-9685-ff5bb260df2e" => "Balanced",
            "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c" => "High performance",
            "e9a42b02-d5df-448d-aa00-03f14749eb61" => "Ultimate Performance",
            "a1841308-3541-4fab-bc81-f71556f20b4a" => "Power saver",
            _ => "Custom",
        };
        var i = raw.LastIndexOf(',');
        return i >= 0 ? raw[(i + 1)..] : raw;
    }
}

/// <summary>Page file configuration.</summary>
public sealed class PageFileCheck : IDiagnosticCheck
{
    public string Name => "Page file";
    public string Category => Categories.Memory;

    public IEnumerable<Finding> Run(ScanContext ctx, CancellationToken ct)
    {
        var usage = Wmi.TryQuery("SELECT Name, AllocatedBaseSize, PeakUsage FROM Win32_PageFileUsage") ?? new();
        if (usage.Count == 0)
            return new[]
            {
                new Finding
                {
                    Severity = Severity.Warning, Category = Categories.Memory,
                    Title = "No page file is configured",
                    Detail = "The page file (virtual memory) is turned off. Programs can crash with 'out of memory' errors even when RAM isn't full, and Windows can't save crash dumps to diagnose blue screens.",
                    Recommendation = "System Properties > Advanced > Performance Settings > Advanced > Virtual memory: tick 'Automatically manage paging file size'.",
                    Source = "Win32_PageFileUsage",
                }
            };
        var auto = Wmi.TryQuery("SELECT AutomaticManagedPagefile FROM Win32_ComputerSystem")?.FirstOrDefault()?.Get<bool>("AutomaticManagedPagefile") ?? true;
        var total = usage.Sum(u => (double)u.Get<uint>("AllocatedBaseSize"));
        var peak = usage.Sum(u => (double)u.Get<uint>("PeakUsage"));
        if (!auto && total > 0 && peak / total > 0.8)
            return new[]
            {
                new Finding
                {
                    Severity = Severity.Info, Category = Categories.Memory,
                    Title = "Manually sized page file is nearly full",
                    Detail = $"The page file is fixed at {total:N0} MB and has peaked at {peak:N0} MB. If it fills up, programs crash.",
                    Recommendation = "Switch the page file back to 'Automatically manage' so Windows can grow it when needed.",
                    Source = "Win32_PageFileUsage",
                }
            };
        return Array.Empty<Finding>();
    }
}

/// <summary>Programs that run at startup, including broken entries.</summary>
public sealed class StartupProgramsCheck : IDiagnosticCheck
{
    public string Name => "Startup programs";
    public string Category => Categories.Performance;

    private const string RunPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string Approved = @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved";

    public IEnumerable<Finding> Run(ScanContext ctx, CancellationToken ct)
    {
        var entries = new List<(string Name, string Command, string Where)>();
        var disabled = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var hive in new[] { RegistryHive.CurrentUser, RegistryHive.LocalMachine })
            foreach (var sub in new[] { "Run", "Run32", "StartupFolder" })
                foreach (var (n, v) in Reg.Values(hive, $@"{Approved}\{sub}"))
                    if (v is byte[] bytes && bytes.Length > 0 && (bytes[0] & 1) == 1) disabled.Add(n);

        foreach (var (n, v) in Reg.Values(RegistryHive.CurrentUser, RunPath)) entries.Add((n, v?.ToString() ?? "", "HKCU Run"));
        foreach (var (n, v) in Reg.Values(RegistryHive.LocalMachine, RunPath)) entries.Add((n, v?.ToString() ?? "", "HKLM Run"));
        foreach (var (n, v) in Reg.Values(RegistryHive.LocalMachine, RunPath, RegistryView.Registry32)) entries.Add((n, v?.ToString() ?? "", "HKLM Run (32-bit)"));
        foreach (var folder in new[] { Environment.GetFolderPath(Environment.SpecialFolder.Startup), Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup) })
        {
            try
            {
                foreach (var f in Directory.GetFiles(folder).Where(f => !f.EndsWith("desktop.ini", StringComparison.OrdinalIgnoreCase)))
                    entries.Add((Path.GetFileName(f), f, "Startup folder"));
            }
            catch { }
        }

        var enabled = entries.Where(e => !disabled.Contains(e.Name)).DistinctBy(e => e.Name.ToLowerInvariant()).ToList();
        var findings = new List<Finding>();

        var broken = enabled.Where(e => e.Where != "Startup folder" && ExePath(e.Command) is { } p && !File.Exists(p)).ToList();
        if (broken.Count > 0)
            findings.Add(new Finding
            {
                Severity = Severity.Info, Category = Categories.Performance,
                Title = $"{Fmt.Plural(broken.Count, "startup entry")} point to missing programs",
                Detail = "These startup entries are left over from software that was uninstalled or moved. They do nothing except slightly slow sign-in.",
                Recommendation = "Remove them with Task Manager > Startup apps or Autoruns (Microsoft Sysinternals).",
                Evidence = broken.Select(b => $"{b.Name}  →  {b.Command}  [{b.Where}]").ToList(),
                Source = "Run keys",
            });

        if (enabled.Count > 10)
            findings.Add(new Finding
            {
                Severity = enabled.Count > 18 ? Severity.Warning : Severity.Info, Category = Categories.Performance,
                Title = $"{enabled.Count} programs start automatically with Windows",
                Detail = "Every startup program slows down sign-in and uses memory in the background.",
                Recommendation = "Open Task Manager > Startup apps and disable anything you don't need running all the time (game launchers, updaters, chat apps).",
                Evidence = enabled.Select(e => $"{e.Name}  [{e.Where}]").ToList(),
                Source = "Run keys / Startup folders",
            });
        else
            findings.Add(new Finding
            {
                Severity = Severity.Good, Category = Categories.Performance,
                Title = $"{Fmt.Plural(enabled.Count, "startup program")}",
                Detail = "A reasonable number of programs start with Windows.",
                Evidence = enabled.Select(e => $"{e.Name}  [{e.Where}]").ToList(),
            });
        return findings;
    }

    internal static string? ExePath(string command)
    {
        if (string.IsNullOrWhiteSpace(command)) return null;
        var c = Environment.ExpandEnvironmentVariables(command.Trim());
        string path;
        if (c.StartsWith('"')) { var end = c.IndexOf('"', 1); path = end > 0 ? c[1..end] : c.Trim('"'); }
        else { var i = c.IndexOf(".exe", StringComparison.OrdinalIgnoreCase); path = i > 0 ? c[..(i + 4)] : c.Split(' ')[0]; }
        if (!Path.IsPathRooted(path)) return null; // e.g. "rundll32 ..." resolved via PATH
        return path;
    }
}

/// <summary>Automatic services that failed (stopped with an error).</summary>
public sealed class FailedServicesCheck : IDiagnosticCheck
{
    public string Name => "Failed services";
    public string Category => Categories.Devices;

    public IEnumerable<Finding> Run(ScanContext ctx, CancellationToken ct)
    {
        var failed = (Wmi.TryQuery("SELECT Name, DisplayName, State, ExitCode, PathName FROM Win32_Service WHERE StartMode='Auto' AND State<>'Running'") ?? new())
            .Where(s => s.Get<uint>("ExitCode") is not (0 or 1077)).ToList();
        if (failed.Count == 0) return Array.Empty<Finding>();
        return new[]
        {
            new Finding
            {
                Severity = Severity.Info, Category = Categories.Devices,
                Title = $"{Fmt.Plural(failed.Count, "automatic service")} stopped with an error",
                Detail = "These services are set to start automatically but are not running and reported an error code. Leftover services from uninstalled software are common.",
                Recommendation = "If a related feature or program isn't working, reinstall it. Otherwise these are usually safe to ignore.",
                Evidence = failed.Select(s => $"{s.Str("DisplayName")} ({s.Str("Name")}), exit code {s.Get<uint>("ExitCode")}").ToList(),
                Source = "Win32_Service",
            }
        };
    }
}

/// <summary>Optional gaming-related settings (informational only).</summary>
public sealed class GamingSettingsCheck : IDiagnosticCheck
{
    public string Name => "Gaming settings";
    public string Category => Categories.Performance;

    public IEnumerable<Finding> Run(ScanContext ctx, CancellationToken ct)
    {
        var list = new List<Finding>();
        if (Reg.GetInt(RegistryHive.CurrentUser, @"Software\Microsoft\GameBar", "AutoGameModeEnabled") == 0)
            list.Add(new Finding
            {
                Severity = Severity.Info, Category = Categories.Performance,
                Title = "Game Mode is turned off",
                Detail = "Game Mode stops Windows Update from installing drivers and showing restart notifications while you play, and prioritises the game.",
                Recommendation = "Settings > Gaming > Game Mode: On (optional).",
                Source = @"HKCU\Software\Microsoft\GameBar\AutoGameModeEnabled",
            });
        if (Reg.GetInt(RegistryHive.LocalMachine, @"SYSTEM\CurrentControlSet\Control\GraphicsDrivers", "HwSchMode") == 1)
            list.Add(new Finding
            {
                Severity = Severity.Info, Category = Categories.Graphics,
                Title = "Hardware-accelerated GPU scheduling is off",
                Detail = "This feature can slightly reduce latency, and it is required for DLSS Frame Generation on NVIDIA RTX 40/50 GPUs.",
                Recommendation = "Settings > System > Display > Graphics > Advanced graphics settings (optional; requires restart).",
                Source = @"HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers\HwSchMode",
            });
        return list;
    }
}
