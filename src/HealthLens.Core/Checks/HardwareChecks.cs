using HealthLens.Core.Util;

namespace HealthLens.Core.Checks;

/// <summary>RAM amount, usage, configuration (speed, channels, mixed sticks).</summary>
public sealed class MemoryCheck : IDiagnosticCheck
{
    public string Name => "Memory (RAM)";
    public string Category => Categories.Memory;

    public IEnumerable<Finding> Run(ScanContext ctx, CancellationToken ct)
    {
        var findings = new List<Finding>();
        var os = Wmi.Query("SELECT TotalVisibleMemorySize, FreePhysicalMemory FROM Win32_OperatingSystem").First();
        double totalKb = os.Get<ulong>("TotalVisibleMemorySize"), freeKb = os.Get<ulong>("FreePhysicalMemory");
        double totalGb = totalKb / 1024 / 1024;
        var usedPct = (1 - freeKb / totalKb) * 100;

        var sticks = Wmi.Query("SELECT Capacity, Speed, ConfiguredClockSpeed, DeviceLocator, Manufacturer, PartNumber FROM Win32_PhysicalMemory");
        var evidence = sticks.Select(s =>
            $"{s.Str("DeviceLocator")}: {Fmt.Bytes(s.Get<ulong>("Capacity"))} {s.Str("Manufacturer")} {s.Str("PartNumber")} @ {s.Get<uint>("ConfiguredClockSpeed")} MT/s (rated {s.Get<uint>("Speed")})").ToList();

        if (totalGb < 7.5)
            findings.Add(new Finding
            {
                Severity = Severity.Warning, Category = Categories.Memory,
                Title = $"Only {totalGb:0.#} GB of RAM",
                Detail = "Modern Windows with a browser and a few apps open comfortably uses 8 GB or more. With this little RAM the PC constantly swaps to disk.",
                Recommendation = "Upgrading to at least 16 GB will make a large difference.",
                Evidence = evidence, Source = "Win32_PhysicalMemory",
            });

        if (usedPct > 90)
            findings.Add(new Finding
            {
                Severity = Severity.Warning, Category = Categories.Memory,
                Title = $"RAM is {usedPct:0}% full right now",
                Detail = $"{Fmt.Bytes(freeKb * 1024)} of {Fmt.Bytes(totalKb * 1024)} free. When RAM fills up, Windows pages to disk and everything slows down.",
                Recommendation = "Check the Live Monitor tab to see which programs use the most memory.",
                Source = "Win32_OperatingSystem",
            });

        if (sticks.Count > 0)
        {
            var configured = sticks.Select(s => s.Get<uint>("ConfiguredClockSpeed")).Where(v => v > 0).DefaultIfEmpty(0u).Min();
            var rated = sticks.Select(s => s.Get<uint>("Speed")).Where(v => v > 0).DefaultIfEmpty(0u).Max();
            // The modules' SPD "Speed" is the JEDEC default, so also read the kit's advertised speed from its part number.
            var kitSpeeds = sticks.Select(s => PartNumberSpeed(s.Str("PartNumber"))).ToList();
            var kitMin = kitSpeeds.All(k => k > 0) ? kitSpeeds.Min() : 0;
            if (configured > 0 && kitMin > 0 && configured < kitMin * 0.9)
                findings.Add(new Finding
                {
                    Severity = Env.IsPortable ? Severity.Info : Severity.Warning, Category = Categories.Memory,
                    Title = $"RAM is running at {configured} MT/s but is sold as {kitMin} MT/s (XMP/EXPO likely off)",
                    Detail = $"The installed memory is rated for {kitMin} MT/s according to its part number, but it is running at the default {configured} MT/s. The XMP/EXPO memory profile in the BIOS is probably disabled, which costs performance, especially in games.",
                    Recommendation = "Enter the BIOS and enable XMP (Intel) or EXPO/DOCP (AMD). With mixed kits, choose the slower kit's speed. If the PC becomes unstable afterwards, turn it back off.",
                    Evidence = evidence, Source = "Win32_PhysicalMemory (part numbers)",
                });
            else if (configured > 0 && rated > 0 && configured < rated * 0.9)
                findings.Add(new Finding
                {
                    Severity = Severity.Info, Category = Categories.Memory,
                    Title = $"RAM is running below its rated speed ({configured} vs {rated} MT/s)",
                    Detail = "The memory is running slower than the speed the modules report. Usually this means the XMP/EXPO memory profile isn't enabled in the BIOS. Some laptops and CPUs also cap memory speed.",
                    Recommendation = "If this is a desktop, enabling XMP/EXPO in the BIOS can improve performance. If you get crashes after enabling it, turn it back off.",
                    Evidence = evidence, Source = "Win32_PhysicalMemory",
                });

            if (sticks.Count == 1 && !Env.IsPortable)
                findings.Add(new Finding
                {
                    Severity = Severity.Info, Category = Categories.Memory,
                    Title = "Single RAM stick (single-channel memory)",
                    Detail = "Only one memory module is installed, so memory runs in single-channel mode with half the bandwidth. That costs noticeable performance in games and with integrated graphics.",
                    Recommendation = "Using two matching sticks (e.g. 2×8 GB instead of 1×16 GB) enables dual-channel.",
                    Evidence = evidence, Source = "Win32_PhysicalMemory",
                });

            var distinct = sticks.Select(s => (s.Get<ulong>("Capacity"), s.Str("PartNumber"))).Distinct().Count();
            if (sticks.Count > 1 && distinct > 1)
                findings.Add(new Finding
                {
                    Severity = Severity.Info, Category = Categories.Memory,
                    Title = "Mixed RAM modules installed",
                    Detail = "The installed memory sticks have different sizes or part numbers. Mixed kits often have to run at lower speeds and are a common source of instability with XMP/EXPO.",
                    Recommendation = "If you see random crashes, test with only one matched kit installed.",
                    Evidence = evidence, Source = "Win32_PhysicalMemory",
                });
        }

        if (!findings.Any(f => f.Severity <= Severity.Warning))
            findings.Add(new Finding
            {
                Severity = Severity.Good, Category = Categories.Memory,
                Title = $"{totalGb:0} GB RAM, {usedPct:0}% in use",
                Detail = "Memory amount and usage look fine.",
                Evidence = evidence,
            });
        return findings;
    }

    private static readonly System.Text.RegularExpressions.Regex SpeedRx = new(
        @"(?<!\d)(2400|2666|2667|2800|2933|3000|3200|3333|3466|3600|3733|3866|4000|4133|4266|4400|4600|4800|5200|5600|6000|6200|6400|6600|6800|7200|7600|8000|8200)(?!\d)");

    /// <summary>Extracts the advertised speed from a retail part number, e.g. CMK16GX4M2B3200C16 → 3200.</summary>
    internal static int PartNumberSpeed(string part)
    {
        var m = SpeedRx.Match(part ?? "");
        return m.Success ? int.Parse(m.Value) : 0;
    }
}

/// <summary>CPU throttling, temperatures, and current clocks.</summary>
public sealed class CpuCheck : IDiagnosticCheck
{
    public string Name => "CPU & temperatures";
    public string Category => Categories.Cpu;

    public IEnumerable<Finding> Run(ScanContext ctx, CancellationToken ct)
    {
        var findings = new List<Finding>();
        var cpu = Wmi.Query("SELECT Name, NumberOfCores, NumberOfLogicalProcessors FROM Win32_Processor").FirstOrDefault();
        var name = cpu?.Str("Name") ?? "CPU";

        // Performance limit (% of max frequency allowed by firmware/thermals/power).
        var perf = Wmi.TryQuery("SELECT Name, PercentPerformanceLimit FROM Win32_PerfFormattedData_Counters_ProcessorInformation WHERE Name='_Total'")?.FirstOrDefault();
        var limit = perf?.Get<uint>("PercentPerformanceLimit") ?? 100;
        if (perf is not null && limit > 0 && limit < 90)
            findings.Add(new Finding
            {
                Severity = Severity.Warning, Category = Categories.Cpu,
                Title = $"CPU is being limited to {limit}% of its performance",
                Detail = $"Windows reports the {name} is currently capped at {limit}% of its maximum performance. This is caused by heat, power limits, a power-saving plan, or (on laptops) running on battery.",
                Recommendation = "Plug in the charger (laptops), use the Balanced or Best Performance power mode, and clean dust from the cooler and fans.",
                Source = "Processor Information performance counter",
            });

        // ACPI thermal zones (admin only, and not all boards report real values).
        var temps = (Wmi.TryQuery("SELECT InstanceName, CurrentTemperature FROM MSAcpi_ThermalZoneTemperature", @"root\wmi") ?? new())
            .Select(z => (Zone: z.Str("InstanceName"), C: z.Get<uint>("CurrentTemperature") / 10.0 - 273.15))
            .Where(t => t.C is > 5 and < 125).ToList();
        if (temps.Count > 0)
        {
            var hottest = temps.MaxBy(t => t.C);
            var ev = temps.Select(t => $"{t.Zone}: {t.C:0}°C").ToList();
            if (hottest.C >= 90)
                findings.Add(new Finding
                {
                    Severity = Severity.Critical, Category = Categories.Cpu,
                    Title = $"System is very hot ({hottest.C:0}°C)",
                    Detail = "A motherboard thermal sensor reports a very high temperature. Sustained heat causes throttling, crashes and sudden shutdowns.",
                    Recommendation = "Clean dust from fans and heatsinks, make sure all fans spin, and check the CPU cooler is seated correctly.",
                    Evidence = ev, Source = "MSAcpi_ThermalZoneTemperature",
                });
            else if (hottest.C >= 80)
                findings.Add(new Finding
                {
                    Severity = Severity.Warning, Category = Categories.Cpu,
                    Title = $"System is running warm ({hottest.C:0}°C)",
                    Detail = "A motherboard thermal sensor reports a high temperature.",
                    Recommendation = "Check airflow and dust. Note that some boards report this sensor inaccurately.",
                    Evidence = ev, Source = "MSAcpi_ThermalZoneTemperature",
                });
        }

        if (findings.Count == 0)
            findings.Add(new Finding
            {
                Severity = Severity.Good, Category = Categories.Cpu,
                Title = name,
                Detail = $"{cpu?.Get<uint>("NumberOfCores")} cores / {cpu?.Get<uint>("NumberOfLogicalProcessors")} threads, no throttling detected" +
                         (temps.Count > 0 ? $", thermal zones up to {temps.Max(t => t.C):0}°C." : ". (Temperature sensors aren't exposed to Windows on this PC, or need admin rights.)"),
                Source = "Win32_Processor",
            });
        return findings;
    }
}

/// <summary>Laptop battery wear.</summary>
public sealed class BatteryCheck : IDiagnosticCheck
{
    public string Name => "Battery";
    public string Category => Categories.Power;

    public IEnumerable<Finding> Run(ScanContext ctx, CancellationToken ct)
    {
        if (Wmi.TryQuery("SELECT DeviceID FROM Win32_Battery") is not { Count: > 0 }) return Array.Empty<Finding>();
        var design = Wmi.TryQuery("SELECT DesignedCapacity FROM BatteryStaticData", @"root\wmi")?.FirstOrDefault()?.Get<uint>("DesignedCapacity") ?? 0;
        var full = Wmi.TryQuery("SELECT FullChargedCapacity FROM BatteryFullChargedCapacity", @"root\wmi")?.FirstOrDefault()?.Get<uint>("FullChargedCapacity") ?? 0;
        var cycles = Wmi.TryQuery("SELECT CycleCount FROM BatteryCycleCount", @"root\wmi")?.FirstOrDefault()?.Get<uint>("CycleCount") ?? 0;
        if (design == 0 || full == 0) return Array.Empty<Finding>();

        var health = Math.Min(100.0, full * 100.0 / design);
        var wear = 100 - health;
        return new[]
        {
            new Finding
            {
                Severity = wear >= 50 ? Severity.Critical : wear >= 25 ? Severity.Warning : Severity.Good,
                Category = Categories.Power,
                Title = wear >= 25 ? $"Battery has lost {wear:0}% of its capacity" : $"Battery health {health:0}%",
                Detail = $"Designed for {design:N0} mWh, it now holds {full:N0} mWh when full." + (cycles > 0 ? $" Charge cycles: {cycles}." : ""),
                Recommendation = wear >= 25 ? "Expect shorter battery life. A heavily worn battery can also cause sudden shutdowns. Consider a replacement." : null,
                Source = @"root\wmi BatteryStaticData / BatteryFullChargedCapacity",
            }
        };
    }
}
