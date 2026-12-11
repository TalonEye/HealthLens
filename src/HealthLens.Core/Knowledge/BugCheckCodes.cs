namespace HealthLens.Core.Knowledge;

/// <summary>Plain-English meaning of common blue-screen stop codes.</summary>
public static class BugCheckCodes
{
    private static readonly Dictionary<uint, (string Name, string Hint)> Codes = new()
    {
        [0x0A] = ("IRQL_NOT_LESS_OR_EQUAL", "Usually a faulty driver, sometimes bad RAM."),
        [0x19] = ("BAD_POOL_HEADER", "Memory corruption, usually from a driver. Test RAM and update drivers."),
        [0x1A] = ("MEMORY_MANAGEMENT", "Strongly points to RAM problems or unstable memory overclock (XMP/EXPO). Run a memory test."),
        [0x1E] = ("KMODE_EXCEPTION_NOT_HANDLED", "A kernel driver crashed. Update drivers, especially recently installed ones."),
        [0x3B] = ("SYSTEM_SERVICE_EXCEPTION", "Often a graphics, antivirus or anti-cheat driver. Update the GPU driver first."),
        [0x4E] = ("PFN_LIST_CORRUPT", "Memory corruption, often bad RAM or a storage driver."),
        [0x50] = ("PAGE_FAULT_IN_NONPAGED_AREA", "Faulty driver, bad RAM, or antivirus. Test RAM and update drivers."),
        [0x7A] = ("KERNEL_DATA_INPAGE_ERROR", "Windows couldn't read data from disk. Check drive health and cables."),
        [0x77] = ("KERNEL_STACK_INPAGE_ERROR", "Disk read failure. Check drive health and cables."),
        [0x7E] = ("SYSTEM_THREAD_EXCEPTION_NOT_HANDLED", "A system driver crashed. Update drivers."),
        [0x7F] = ("UNEXPECTED_KERNEL_MODE_TRAP", "Often hardware: RAM, overheating, or overclock instability."),
        [0x9C] = ("MACHINE_CHECK_EXCEPTION", "CPU hardware error. Check temperatures and remove overclocks."),
        [0x9F] = ("DRIVER_POWER_STATE_FAILURE", "A driver didn't handle sleep/wake correctly. Update chipset, network and GPU drivers."),
        [0xC2] = ("BAD_POOL_CALLER", "A driver misused memory. Update drivers."),
        [0xD1] = ("DRIVER_IRQL_NOT_LESS_OR_EQUAL", "A specific driver accessed invalid memory. Network and GPU drivers are frequent culprits."),
        [0xEF] = ("CRITICAL_PROCESS_DIED", "A core Windows process died. Possibly corrupt system files or a failing disk."),
        [0xF4] = ("CRITICAL_OBJECT_TERMINATION", "A critical process ended unexpectedly. Often storage problems."),
        [0xFC] = ("ATTEMPTED_EXECUTE_OF_NOEXECUTE_MEMORY", "Driver bug or memory corruption."),
        [0x101] = ("CLOCK_WATCHDOG_TIMEOUT", "A CPU core stopped responding. Usually CPU overclock/undervolt instability or BIOS issues."),
        [0x109] = ("CRITICAL_STRUCTURE_CORRUPTION", "Kernel memory was modified. Bad RAM or a misbehaving driver."),
        [0x116] = ("VIDEO_TDR_FAILURE", "The graphics driver hung and couldn't recover. Update/clean-install the GPU driver and check GPU temps and power."),
        [0x117] = ("VIDEO_TDR_TIMEOUT_DETECTED", "The graphics driver stopped responding. Update the GPU driver."),
        [0x141] = ("VIDEO_ENGINE_TIMEOUT_DETECTED", "A GPU engine hung and was reset. Update/clean-install the GPU driver and check GPU temps, overclocks and power cables."),
        [0x124] = ("WHEA_UNCORRECTABLE_ERROR", "Fatal hardware error: CPU, RAM, or overclock instability, or overheating. Reset BIOS to defaults to test."),
        [0x133] = ("DPC_WATCHDOG_VIOLATION", "A driver took too long. Often storage (SSD firmware/SATA driver) or network drivers."),
        [0x139] = ("KERNEL_SECURITY_CHECK_FAILURE", "A driver corrupted kernel data. Update drivers and test RAM."),
        [0x13A] = ("KERNEL_MODE_HEAP_CORRUPTION", "A driver corrupted kernel memory. GPU drivers are frequent culprits."),
        [0x154] = ("UNEXPECTED_STORE_EXCEPTION", "Usually a failing or problematic storage drive."),
        [0x1E0] = ("ILLEGAL_ATS_INITIALIZATION", "Device/IOMMU issue. Update BIOS and chipset drivers."),
    };

    public static string Describe(uint code)
    {
        if (Codes.TryGetValue(code, out var c)) return $"0x{code:X8} {c.Name}: {c.Hint}";
        return $"0x{code:X8}";
    }

    public static string? Hint(uint code) => Codes.TryGetValue(code, out var c) ? c.Hint : null;
    public static string Name(uint code) => Codes.TryGetValue(code, out var c) ? c.Name : $"0x{code:X}";

    /// <summary>Reads the bug check code from a kernel minidump header (PAGEDU64 / PAGEDUMP). Read-only.</summary>
    public static uint? ReadFromDump(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var buf = new byte[0x60];
            if (fs.Read(buf, 0, buf.Length) < buf.Length) return null;
            var sig = System.Text.Encoding.ASCII.GetString(buf, 0, 8);
            if (sig == "PAGEDU64") return BitConverter.ToUInt32(buf, 0x38);
            if (sig == "PAGEDUMP") return BitConverter.ToUInt32(buf, 0x20);
            return null;
        }
        catch { return null; }
    }
}
