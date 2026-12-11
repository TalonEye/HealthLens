namespace HealthLens.Core.Knowledge;

/// <summary>A plain-English translation of a well-known Windows event.</summary>
public sealed record KnownEvent(
    Severity Severity,
    string Category,
    string Title,
    string Explanation,
    string Recommendation);

/// <summary>
/// Translates cryptic (provider, event id) pairs into something a normal user understands.
/// Provider names are normalised by stripping the "Microsoft-Windows-" prefix.
/// An id of -1 matches any event from that provider.
/// </summary>
public static class EventKnowledgeBase
{
    private static readonly Dictionary<(string Provider, int Id), KnownEvent> Map = new(new KeyComparer());

    /// <summary>Events Microsoft documents as harmless noise. They are hidden so they don't scare anyone.</summary>
    private static readonly HashSet<(string Provider, int Id)> Ignored = new(new KeyComparer())
    {
        ("DistributedCOM", 10016), ("DistributedCOM", 10010), ("DistributedCOM", 10005),
        ("Kernel-EventTracing", -1), ("ESENT", -1), ("Security-SPP", -1), ("User Device Registration", -1),
        ("Ntfs", 140), ("volmgr", 46), ("TPM-WMI", -1), ("Perflib", -1), ("WMI", 10),
        ("Store", -1), ("AppModel-Runtime", -1), ("Defrag", 264),
    };

    static EventKnowledgeBase()
    {
        // ---- Crashes / unexpected shutdowns ----
        Add("Kernel-Power", 41, Severity.Critical, Categories.Crashes,
            "PC restarted without shutting down cleanly",
            "Windows rebooted without a proper shutdown. Causes include a crash (blue screen), a freeze that needed a hard reset, power loss, an unstable overclock, overheating, or a failing power supply.",
            "If you didn't cut the power yourself, check the crash dumps found by this scan. Also check temperatures, undo any overclock, and test with a known-good power supply or outlet.");
        Add("EventLog", 6008, Severity.Warning, Categories.Crashes,
            "Unexpected shutdown recorded",
            "The previous shutdown was unexpected. This usually goes with Kernel-Power 41.",
            "See the Kernel-Power and blue-screen findings for the likely cause.");
        Add("WER-SystemErrorReporting", 1001, Severity.Critical, Categories.Crashes,
            "Blue screen (BSOD) crash",
            "Windows hit a fatal error and restarted. The bug check code in the evidence identifies the type of failure.",
            "Search the bug check code (e.g. 0x0000003B). Common fixes: update chipset, GPU and storage drivers, test RAM with Windows Memory Diagnostic or MemTest86, and remove any overclock.");
        Add("BugCheck", 1001, Severity.Critical, Categories.Crashes,
            "Blue screen (BSOD) crash",
            "Windows hit a fatal error and restarted.",
            "Update drivers (especially GPU, chipset, storage), test RAM, and remove overclocks.");
        Add("Winlogon", 4005, Severity.Warning, Categories.Crashes,
            "Windows logon process crashed",
            "The Windows logon process stopped unexpectedly, which forces you back to the sign-in screen.",
            "Usually caused by corrupted system files or shell extensions. Running 'sfc /scannow' from an admin terminal is a common fix.");
        Add("Resource-Exhaustion-Detector", 2004, Severity.Warning, Categories.Memory,
            "System ran low on memory",
            "Windows detected it was running out of virtual memory and may have closed programs.",
            "Close memory-hungry apps, check the page file is enabled and system-managed, or add more RAM.");

        // ---- Hardware errors (WHEA) ----
        Add("WHEA-Logger", 1, Severity.Critical, Categories.Crashes,
            "Fatal hardware error reported at boot",
            "The firmware reported a fatal hardware error (CPU, memory or PCIe) from the previous session.",
            "Check for overheating, reseat RAM and expansion cards, update the BIOS, and remove overclocks / undervolts.");
        Add("WHEA-Logger", 18, Severity.Critical, Categories.Cpu,
            "Fatal CPU hardware error (WHEA 18)",
            "The processor reported a fatal machine-check error. This almost always means CPU instability: an unstable overclock or undervolt, too little voltage, overheating, or a degrading CPU.",
            "Reset BIOS settings to defaults (disable XMP/EXPO and overclocks to test), update the BIOS, and check CPU temperatures under load.");
        Add("WHEA-Logger", 19, Severity.Warning, Categories.Cpu,
            "Corrected CPU hardware error (WHEA 19)",
            "The CPU detected and corrected an internal error. A few are harmless; many suggest instability.",
            "If these repeat, check overclock/undervolt settings and update the BIOS.");
        Add("WHEA-Logger", 17, Severity.Warning, Categories.Devices,
            "Corrected PCI Express error (WHEA 17)",
            "A PCIe device (GPU, NVMe drive, Wi-Fi card) had a bus error that was corrected. Often caused by power-saving link states, a poorly seated card, or a riser cable.",
            "Reseat the device named in the evidence and update chipset drivers and the BIOS. Riser cables and PCIe Gen settings are common culprits.");
        Add("WHEA-Logger", 47, Severity.Warning, Categories.Memory,
            "Corrected memory error (WHEA 47)",
            "A memory error was detected and corrected. This points to unstable or failing RAM.",
            "Run a RAM test (MemTest86 or Windows Memory Diagnostic) and disable XMP/EXPO temporarily to see if the errors stop.");

        // ---- Storage ----
        Add("Disk", 7, Severity.Critical, Categories.Storage,
            "Bad block detected on a disk",
            "A disk reported an unreadable sector. This is an early sign that a drive is failing.",
            "Back up important data NOW, then check the drive's SMART health with the drive maker's tool or CrystalDiskInfo.");
        Add("Disk", 52, Severity.Critical, Categories.Storage,
            "Drive predicts its own failure (SMART)",
            "A drive's built-in SMART monitoring says it is likely to fail soon.",
            "Back up your data immediately and plan to replace this drive.");
        Add("Disk", 154, Severity.Critical, Categories.Storage,
            "Disk hardware error",
            "A disk returned a hardware error during an I/O operation.",
            "Back up data and check drive health and cables.");
        Add("Disk", 11, Severity.Warning, Categories.Storage,
            "Disk controller error",
            "The storage driver detected a controller error. This is often caused by a loose or faulty SATA cable or a failing drive.",
            "Reseat or replace the SATA data cable, try a different port, and check drive health.");
        Add("Disk", 51, Severity.Warning, Categories.Storage,
            "Error during a paging operation",
            "An error occurred while Windows was reading or writing to disk. Can indicate drive or cable problems.",
            "Check drive health and cabling.");
        Add("Disk", 153, Severity.Warning, Categories.Storage,
            "Disk I/O operations had to be retried",
            "The disk had to retry reads or writes. Occasional retries are normal on USB drives. Many retries on an internal drive suggest it is failing.",
            "Check drive health, and check cables if it is a SATA drive.");
        Add("storahci", 129, Severity.Warning, Categories.Storage,
            "Storage device had to be reset",
            "Windows had to reset a SATA device because it stopped responding. Causes include drive firmware issues, aggressive power saving, cables, or a failing drive.",
            "Update the drive firmware and chipset drivers, check cables, and check drive health.");
        Add("stornvme", 129, Severity.Warning, Categories.Storage,
            "NVMe drive had to be reset",
            "Windows had to reset an NVMe SSD because it stopped responding.",
            "Update the SSD firmware and chipset/storage drivers. Check the SSD temperature; NVMe drives throttle or hang when too hot.");
        Add("stornvme", 11, Severity.Warning, Categories.Storage,
            "NVMe controller error",
            "The NVMe driver reported a controller error.",
            "Update the SSD firmware, reseat the drive, and check drive health.");
        Add("Ntfs", 55, Severity.Critical, Categories.Storage,
            "File system corruption detected",
            "NTFS found a corrupt structure on a volume. Data on that drive may be at risk.",
            "Back up your data, then run 'chkdsk <drive>: /scan' from an admin terminal to check the volume.");
        Add("Ntfs", 98, Severity.Warning, Categories.Storage,
            "Volume needs a disk check",
            "Windows flagged a volume that needs to be checked for errors.",
            "Run 'chkdsk <drive>: /scan' (read-only scan) from an admin terminal.");
        Add("volmgr", 161, Severity.Warning, Categories.Crashes,
            "Crash dump could not be written",
            "Windows tried to save a crash dump but failed. This usually means the page file is disabled or too small, so crash details are lost.",
            "Keep the page file enabled and system-managed on the system drive.");
        Add("volsnap", 25, Severity.Info, Categories.Storage,
            "Restore points were deleted",
            "System Restore shadow copies were deleted, usually because the drive ran low on space.",
            "Free up disk space if you rely on System Restore.");
        Add("volsnap", 35, Severity.Info, Categories.Storage,
            "System Restore storage couldn't grow",
            "Shadow copies were aborted because their storage area couldn't grow (usually low disk space).",
            "Free up disk space if you rely on System Restore.");
        Add("WinREAgent", 4502, Severity.Warning, Categories.Updates,
            "The Windows Recovery Environment update failed",
            "Windows couldn't update its recovery environment (WinRE), the tools used for Startup Repair and Reset this PC. " +
            "The usual cause is a recovery partition that is too small for the update, or a full system drive.",
            "Free up space on C: first. If it keeps failing, Microsoft's guide 'Instructions to manually resize your partition to install the WinRE update' explains how to enlarge the recovery partition. Only do this with a backup.");
        Add("volsnap", 36, Severity.Info, Categories.Storage,
            "Restore points were aborted",
            "Shadow copies were aborted because there wasn't enough space.",
            "Free up disk space if you rely on System Restore.");

        // ---- Graphics ----
        Add("Display", 4101, Severity.Warning, Categories.Graphics,
            "Graphics driver stopped responding and recovered",
            "The GPU driver froze and Windows reset it (a TDR). You may have seen a black screen flicker or a game crash.",
            "Clean-install the latest GPU driver, remove GPU overclocks, check GPU temperatures, and make sure the PCIe power cables are firmly connected.");
        Add("nvlddmkm", -1, Severity.Warning, Categories.Graphics,
            "NVIDIA driver reported errors",
            "The NVIDIA kernel driver logged errors. Typical causes are driver bugs, GPU overclocks, overheating, or power delivery.",
            "Clean-install the NVIDIA driver (use the 'clean installation' option), remove GPU overclocks, and check power cables.");
        Add("amdkmdag", -1, Severity.Warning, Categories.Graphics,
            "AMD graphics driver reported errors",
            "The AMD kernel driver logged errors.",
            "Clean-install the AMD driver (AMD Cleanup Utility + fresh install), remove GPU tuning, and check temperatures.");
        Add("amdwddmg", -1, Severity.Warning, Categories.Graphics,
            "AMD graphics driver reported errors",
            "The AMD display driver logged errors.",
            "Clean-install the AMD driver and remove GPU tuning.");
        Add("igfx", -1, Severity.Info, Categories.Graphics,
            "Intel graphics driver reported errors",
            "The Intel integrated graphics driver logged errors.",
            "Update the Intel graphics driver from Intel or your PC maker.");

        // ---- CPU / power ----
        Add("Kernel-Processor-Power", 37, Severity.Warning, Categories.Cpu,
            "CPU speed is being limited by firmware",
            "The processor was throttled by the system firmware, usually because of heat or power limits.",
            "Clean dust from fans and heatsinks, check the CPU cooler is mounted properly, and avoid the 'Power saver' plan when plugged in.");

        // ---- Services ----
        Add("Service Control Manager", 7000, Severity.Warning, Categories.Devices,
            "A service failed to start",
            "A Windows service or driver could not start.",
            "Check the service name in the evidence. Leftover services from uninstalled software are common and harmless. Otherwise reinstall the related program or driver.");
        Add("Service Control Manager", 7009, Severity.Warning, Categories.Devices,
            "A service timed out while starting",
            "A service took too long to start.",
            "Slow startup or a misbehaving program. Check the service named in the evidence.");
        Add("Service Control Manager", 7023, Severity.Info, Categories.Devices,
            "A service stopped with an error",
            "A service terminated and reported an error.",
            "Check the service named in the evidence if you notice a related feature not working.");
        Add("Service Control Manager", 7024, Severity.Info, Categories.Devices,
            "A service stopped with a service-specific error", "A service terminated with an error code.",
            "Check the service named in the evidence.");
        Add("Service Control Manager", 7031, Severity.Warning, Categories.Crashes,
            "A service crashed unexpectedly",
            "A Windows service terminated unexpectedly and may have been restarted automatically.",
            "If the same service crashes repeatedly, update or reinstall the software it belongs to.");
        Add("Service Control Manager", 7034, Severity.Warning, Categories.Crashes,
            "A service crashed unexpectedly",
            "A Windows service terminated unexpectedly.",
            "If it repeats, update or reinstall the software it belongs to.");

        // ---- Updates ----
        Add("WindowsUpdateClient", 20, Severity.Warning, Categories.Updates,
            "A Windows Update failed to install",
            "One or more updates failed to install.",
            "Open Settings > Windows Update and retry. If it keeps failing, run the Windows Update troubleshooter.");

        // ---- Network ----
        Add("Tcpip", 4199, Severity.Warning, Categories.Network,
            "IP address conflict",
            "Another device on your network is using the same IP address.",
            "Restart your router. If you set a static IP, make sure no other device uses it.");
        Add("Time-Service", 129, Severity.Info, Categories.Network,
            "Clock could not sync with a time server", "Windows couldn't reach a time server.",
            "Usually harmless. If your clock is wrong, check your internet connection.");
        Add("DNS-Client", 1014, Severity.Info, Categories.Network,
            "DNS lookups timed out", "Name resolution for some domains timed out.",
            "Occasional timeouts are normal. If websites often fail to load, try a different DNS server in your router.");
        Add("Netwtw", -1, Severity.Info, Categories.Network,
            "Intel Wi-Fi driver reported problems", "The Intel Wi-Fi driver logged errors or disconnects.",
            "Update the Intel Wi-Fi driver from Intel's website.");

        // ---- Windows Search ----
        Add("Search", 7040, Severity.Warning, Categories.Performance,
            "Windows Search index is corrupt",
            "The search index has corrupted data files, so Start menu and File Explorer search may be slow, incomplete, or use lots of CPU/disk while it rebuilds.",
            "Settings > Privacy & security > Searching Windows > Advanced indexing options > Advanced > Rebuild.");
        Add("Search", 7042, Severity.Warning, Categories.Performance,
            "Windows Search stopped because its index is corrupt",
            "The search service shut itself down because the index catalog is corrupt.",
            "Settings > Privacy & security > Searching Windows > Advanced indexing options > Advanced > Rebuild.");

        // ---- Misc drivers ----
        Add("DriverFrameworks-UserMode", 10110, Severity.Info, Categories.Devices,
            "A device driver had a problem", "A user-mode driver (often USB devices or phones) had a problem and may have been restarted.",
            "Usually harmless unless a specific device stops working.");
        Add("Kernel-PnP", 219, Severity.Info, Categories.Devices,
            "A driver failed to load for a device", "Windows couldn't load a driver for a device during startup.",
            "Often harmless (e.g. virtual devices). Check Device Manager if something isn't working.");
        Add("SideBySide", -1, Severity.Info, Categories.Devices,
            "An app has a broken runtime dependency", "A program failed to start because of a missing Visual C++ runtime or a bad manifest.",
            "Reinstall the affected program or the Microsoft Visual C++ Redistributables.");
    }

    private static void Add(string provider, int id, Severity sev, string cat, string title, string explain, string rec)
        => Map[(provider, id)] = new KnownEvent(sev, cat, title, explain, rec);

    public static string Normalize(string? provider)
    {
        if (string.IsNullOrEmpty(provider)) return "";
        const string p = "Microsoft-Windows-";
        return provider.StartsWith(p, StringComparison.OrdinalIgnoreCase) ? provider[p.Length..] : provider;
    }

    public static KnownEvent? Lookup(string? provider, int id)
    {
        var n = Normalize(provider);
        if (Map.TryGetValue((n, id), out var k)) return k;
        if (Map.TryGetValue((n, -1), out k)) return k;
        // Driver providers often carry version suffixes (e.g. Netwtw08); prefix-match wildcard entries.
        foreach (var kv in Map)
            if (kv.Key.Id == -1 && n.StartsWith(kv.Key.Provider, StringComparison.OrdinalIgnoreCase)) return kv.Value;
        return null;
    }

    public static bool IsIgnored(string? provider, int id)
    {
        var n = Normalize(provider);
        return Ignored.Contains((n, id)) || Ignored.Contains((n, -1));
    }

    private sealed class KeyComparer : IEqualityComparer<(string Provider, int Id)>
    {
        public bool Equals((string Provider, int Id) a, (string Provider, int Id) b)
            => a.Id == b.Id && string.Equals(a.Provider, b.Provider, StringComparison.OrdinalIgnoreCase);
        public int GetHashCode((string Provider, int Id) k)
            => HashCode.Combine(StringComparer.OrdinalIgnoreCase.GetHashCode(k.Provider), k.Id);
    }
}
