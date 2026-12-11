using HealthLens.Core.Util;
using Microsoft.Win32;

namespace HealthLens.Core.Checks;

/// <summary>Antivirus, firewall, UAC, Secure Boot, SMBv1, Remote Desktop, stored auto-logon password.</summary>
public sealed class SecurityCheck : IDiagnosticCheck
{
    public string Name => "Security settings";
    public string Category => Categories.Security;

    public IEnumerable<Finding> Run(ScanContext ctx, CancellationToken ct)
    {
        var findings = new List<Finding>();

        // ---- Antivirus ----
        var avProducts = (Wmi.TryQuery("SELECT displayName, productState FROM AntiVirusProduct", @"root\SecurityCenter2") ?? new())
            .Select(p => (Name: p.Str("displayName"), State: p.Get<uint>("productState"))).ToList();
        var enabledAv = avProducts.Where(p => ((p.State >> 12) & 0xF) == 1).ToList();
        var defender = Wmi.TryQuery("SELECT AntivirusEnabled, RealTimeProtectionEnabled, AntivirusSignatureAge, IsTamperProtected FROM MSFT_MpComputerStatus", @"root\Microsoft\Windows\Defender")?.FirstOrDefault();
        var defRtp = defender?.Get<bool>("RealTimeProtectionEnabled") ?? false;
        var thirdParty = enabledAv.Where(p => !p.Name.Contains("Defender", StringComparison.OrdinalIgnoreCase)).ToList();

        if (enabledAv.Count == 0 && !defRtp)
            findings.Add(new Finding
            {
                Severity = Severity.Critical, Category = Categories.Security,
                Title = "No active antivirus protection",
                Detail = "Neither Microsoft Defender real-time protection nor any other antivirus is active.",
                Recommendation = "Open Windows Security > Virus & threat protection and turn on Real-time protection.",
                Evidence = avProducts.Select(p => $"{p.Name}: state 0x{p.State:X6}").ToList(),
                Source = "SecurityCenter2 / Defender",
            });
        else if (thirdParty.Count == 0 && defender is not null)
        {
            var age = defender.Get<uint>("AntivirusSignatureAge");
            if (age > 7 && age < 10000)
                findings.Add(new Finding
                {
                    Severity = Severity.Warning, Category = Categories.Security,
                    Title = $"Defender virus definitions are {age} days old",
                    Detail = "Microsoft Defender's virus definitions haven't been updated recently, so it may miss new threats.",
                    Recommendation = "Windows Security > Virus & threat protection > Protection updates > Check for updates.",
                    Source = "MSFT_MpComputerStatus",
                });
            if (!defRtp)
                findings.Add(new Finding
                {
                    Severity = Severity.Critical, Category = Categories.Security,
                    Title = "Defender real-time protection is off",
                    Detail = "Microsoft Defender is your antivirus but real-time protection is disabled.",
                    Recommendation = "Windows Security > Virus & threat protection > Manage settings > Real-time protection: On.",
                    Source = "MSFT_MpComputerStatus",
                });
        }

        if (enabledAv.Count > 1 && thirdParty.Count > 1)
            findings.Add(new Finding
            {
                Severity = Severity.Warning, Category = Categories.Security,
                Title = "Multiple antivirus programs are active",
                Detail = "Running two antivirus products at once causes slowdowns, conflicts and even crashes.",
                Recommendation = "Keep one antivirus and uninstall the other(s).",
                Evidence = enabledAv.Select(a => a.Name).ToList(), Source = "SecurityCenter2",
            });

        // ---- Firewall ----
        var fwThird = (Wmi.TryQuery("SELECT displayName, productState FROM FirewallProduct", @"root\SecurityCenter2") ?? new())
            .Any(p => ((p.Get<uint>("productState") >> 12) & 0xF) == 1);
        const string fw = @"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy";
        var off = new List<string>();
        foreach (var (key, label) in new[] { ("DomainProfile", "Domain"), ("StandardProfile", "Private"), ("PublicProfile", "Public") })
            if (Reg.GetInt(RegistryHive.LocalMachine, $@"{fw}\{key}", "EnableFirewall") == 0) off.Add(label);
        if (off.Count > 0 && !fwThird)
            findings.Add(new Finding
            {
                Severity = off.Contains("Public") ? Severity.Critical : Severity.Warning, Category = Categories.Security,
                Title = $"Windows Firewall is off ({string.Join(", ", off)} network{(off.Count > 1 ? "s" : "")})",
                Detail = "The firewall blocks unwanted incoming connections. With it off, any service listening on this PC is exposed to the network, which is especially risky on public Wi-Fi.",
                Recommendation = "Windows Security > Firewall & network protection: turn it on for each network type.",
                Source = $@"HKLM\{fw}",
            });

        // ---- UAC ----
        const string pol = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
        if (Reg.GetInt(RegistryHive.LocalMachine, pol, "EnableLUA") == 0)
            findings.Add(new Finding
            {
                Severity = Severity.Warning, Category = Categories.Security,
                Title = "User Account Control (UAC) is disabled",
                Detail = "With UAC off, every program runs with full administrator rights, so malware can change anything without asking. It also breaks Microsoft Store apps.",
                Recommendation = "Search 'Change User Account Control settings' and set it to the default level (requires restart).",
                Source = $@"HKLM\{pol}\EnableLUA",
            });
        else if (Reg.GetInt(RegistryHive.LocalMachine, pol, "ConsentPromptBehaviorAdmin") == 0)
            findings.Add(new Finding
            {
                Severity = Severity.Info, Category = Categories.Security,
                Title = "UAC prompts are silenced for administrators",
                Detail = "Programs can elevate to administrator without showing a prompt.",
                Recommendation = "Search 'Change User Account Control settings' and use the default level.",
                Source = $@"HKLM\{pol}\ConsentPromptBehaviorAdmin",
            });

        // ---- Secure Boot ----
        if (Reg.GetInt(RegistryHive.LocalMachine, @"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled") == 0)
            findings.Add(new Finding
            {
                Severity = Severity.Info, Category = Categories.Security,
                Title = "Secure Boot is off",
                Detail = "Secure Boot protects against boot-level malware. Some games' anti-cheat systems also require it.",
                Recommendation = "Enable Secure Boot in your BIOS/UEFI settings (Boot or Security section).",
                Source = "SecureBoot\\State",
            });

        // ---- SMBv1 ----
        var smb1 = Reg.GetInt(RegistryHive.LocalMachine, @"SYSTEM\CurrentControlSet\Services\mrxsmb10", "Start");
        if (smb1 is 2 or 3)
            findings.Add(new Finding
            {
                Severity = Severity.Warning, Category = Categories.Security,
                Title = "The obsolete SMBv1 file-sharing protocol is installed",
                Detail = "SMBv1 is a 30-year-old protocol exploited by WannaCry and other worms. Very few devices still need it.",
                Recommendation = "Turn Windows features on or off > uncheck 'SMB 1.0/CIFS File Sharing Support' (unless an old NAS needs it).",
                Source = @"HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10",
            });

        // ---- Remote Desktop ----
        if (Reg.GetInt(RegistryHive.LocalMachine, @"SYSTEM\CurrentControlSet\Control\Terminal Server", "fDenyTSConnections") == 0)
        {
            var nla = Reg.GetInt(RegistryHive.LocalMachine, @"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp", "UserAuthentication");
            findings.Add(new Finding
            {
                Severity = nla == 0 ? Severity.Warning : Severity.Info, Category = Categories.Security,
                Title = nla == 0 ? "Remote Desktop is on without Network Level Authentication" : "Remote Desktop is enabled",
                Detail = "Other computers can connect to this PC with Remote Desktop." + (nla == 0 ? " Network Level Authentication is off, which makes it easier to attack." : ""),
                Recommendation = "If you don't use it, turn it off in Settings > System > Remote Desktop. Never expose port 3389 directly to the internet.",
                Source = @"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server",
            });
        }

        // ---- Plain-text auto-logon password ----
        const string wl = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
        if (Reg.Get(RegistryHive.LocalMachine, wl, "AutoAdminLogon") as string == "1" && Reg.Get(RegistryHive.LocalMachine, wl, "DefaultPassword") is string { Length: > 0 })
            findings.Add(new Finding
            {
                Severity = Severity.Warning, Category = Categories.Security,
                Title = "Your Windows password is stored in plain text for auto-login",
                Detail = "Automatic sign-in is configured with the password stored unencrypted in the registry, where any program can read it. (HealthLens did not read the password itself.)",
                Recommendation = "Disable automatic sign-in, or set it up with Sysinternals Autologon, which stores it encrypted.",
                Source = $@"HKLM\{wl}",
            });

        if (!findings.Any(f => f.Severity <= Severity.Warning))
            findings.Add(new Finding
            {
                Severity = Severity.Good, Category = Categories.Security,
                Title = "Core security settings look good",
                Detail = "Antivirus is active, the firewall is on, and UAC is enabled.",
                Evidence = enabledAv.Select(a => $"Antivirus: {a.Name}").ToList(),
            });
        return findings;
    }
}
