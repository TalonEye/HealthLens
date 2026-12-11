using HealthLens.Core.Util;
using Microsoft.Win32;

namespace HealthLens.Core.Checks;

/// <summary>Drive health (SMART / Storage Spaces reliability), free space, SSD settings.</summary>
public sealed class StorageCheck : IDiagnosticCheck
{
    public string Name => "Drive health & space";
    public string Category => Categories.Storage;

    private const string StorageNs = @"root\Microsoft\Windows\Storage";

    public IEnumerable<Finding> Run(ScanContext ctx, CancellationToken ct)
    {
        var findings = new List<Finding>();
        var disks = Wmi.TryQuery("SELECT DeviceId, ObjectId, FriendlyName, MediaType, BusType, HealthStatus, OperationalStatus, Size FROM MSFT_PhysicalDisk", StorageNs) ?? new();
        // Each disk's SMART-style counters are linked to it by association (admin only). Keyed by the disk's DeviceId.
        var reliability = new Dictionary<string, System.Management.ManagementBaseObject>();
        foreach (var d in disks)
        {
            var objectId = d.Str("ObjectId");
            if (string.IsNullOrEmpty(objectId)) continue;
            var escaped = objectId.Replace("\\", "\\\\").Replace("\"", "\\\"");
            var r = Wmi.TryQuery($"ASSOCIATORS OF {{MSFT_PhysicalDisk.ObjectId=\"{escaped}\"}} WHERE ResultClass = MSFT_StorageReliabilityCounter", StorageNs)?.FirstOrDefault();
            if (r is not null) reliability[d.Str("DeviceId")] = r;
        }
        bool anySsd = false;
        var healthy = new List<string>();

        foreach (var d in disks)
        {
            var name = d.Str("FriendlyName");
            var id = d.Str("DeviceId");
            var media = d.Get<ushort>("MediaType") switch { 3 => "HDD", 4 => "SSD", 5 => "SCM", _ => "Drive" };
            var bus = d.Get<ushort>("BusType") switch { 17 => "NVMe", 11 => "SATA", 7 => "USB", 8 => "RAID", 10 => "SAS", _ => "" };
            if (media == "SSD" || bus == "NVMe") anySsd = true;
            var label = $"{name} ({Fmt.Bytes(d.Get<ulong>("Size"))} {bus} {media})".Replace("  ", " ");
            var health = d.Get<ushort>("HealthStatus");

            if (health == 2)
                findings.Add(new Finding
                {
                    Severity = Severity.Critical, Category = Categories.Storage,
                    Title = $"Drive reports UNHEALTHY: {name}",
                    Detail = $"Windows reports that {label} is unhealthy. The drive may fail at any time.",
                    Recommendation = "Back up everything on this drive immediately and replace it.",
                    Source = "MSFT_PhysicalDisk.HealthStatus",
                });
            else if (health == 1)
                findings.Add(new Finding
                {
                    Severity = Severity.Warning, Category = Categories.Storage,
                    Title = $"Drive health warning: {name}",
                    Detail = $"Windows reports a health warning for {label}. Common causes are SMART thresholds being crossed or a worn-out SSD.",
                    Recommendation = "Back up your data and check the drive with the manufacturer's tool or CrystalDiskInfo.",
                    Source = "MSFT_PhysicalDisk.HealthStatus",
                });
            var line = label;

            if (reliability.TryGetValue(id, out var r))
            {
                var temp = r.Get<byte>("Temperature");
                var tmax = r.Get<byte>("TemperatureMax");
                var wear = r.Get<byte>("Wear");
                var rerr = r.Get<ulong>("ReadErrorsUncorrected");
                var hours = r.Get<uint>("PowerOnHours");
                var facts = new List<string>();
                if (temp > 0) facts.Add($"{temp}°C");
                if (media != "HDD" && (wear > 0 || bus == "NVMe")) facts.Add($"{wear}% worn");
                if (hours > 0) facts.Add($"{hours:N0} h powered on");
                if (facts.Count > 0) line += "  " + string.Join(", ", facts);
                var limit = media == "HDD" ? 55 : 70;
                if (temp > 0 && temp >= limit)
                    findings.Add(new Finding
                    {
                        Severity = Severity.Warning, Category = Categories.Storage,
                        Title = $"{name} is running hot ({temp}°C)",
                        Detail = $"{label} is at {temp}°C" + (tmax > 0 ? $" (rated max {tmax}°C)." : ".") + " Hot drives slow down (throttle) and wear out faster.",
                        Recommendation = media == "HDD" ? "Improve case airflow around the drive." : "Add a heatsink to the NVMe SSD or improve airflow over the M.2 slot.",
                        Source = "MSFT_StorageReliabilityCounter",
                    });
                if (wear >= 80)
                    findings.Add(new Finding
                    {
                        Severity = wear >= 95 ? Severity.Critical : Severity.Warning, Category = Categories.Storage,
                        Title = $"SSD is {wear}% worn: {name}",
                        Detail = $"{label} has used about {wear}% of its rated write endurance.",
                        Recommendation = "Plan to replace this SSD and keep backups current.",
                        Source = "MSFT_StorageReliabilityCounter.Wear",
                    });
                if (rerr > 0)
                    findings.Add(new Finding
                    {
                        Severity = Severity.Critical, Category = Categories.Storage,
                        Title = $"{name} has {rerr} uncorrectable read errors",
                        Detail = $"{label} failed to read data it had stored. That is a strong sign of a failing drive." + (hours > 0 ? $" Power-on time: {hours:N0} hours." : ""),
                        Recommendation = "Back up immediately and replace the drive.",
                        Source = "MSFT_StorageReliabilityCounter",
                    });
            }
            if (health == 0) healthy.Add(line);
        }

        // Legacy SMART predict-failure flag (admin only).
        foreach (var s in Wmi.TryQuery("SELECT InstanceName, PredictFailure FROM MSStorageDriver_FailurePredictStatus", @"root\wmi") ?? new())
            if (s.Get<bool>("PredictFailure"))
                findings.Add(new Finding
                {
                    Severity = Severity.Critical, Category = Categories.Storage,
                    Title = "SMART predicts a drive failure",
                    Detail = $"The drive '{s.Str("InstanceName")}' reports that SMART predicts failure.",
                    Recommendation = "Back up now and replace this drive.",
                    Source = "MSStorageDriver_FailurePredictStatus",
                });

        if (!ctx.IsElevated && reliability.Count == 0 && disks.Count > 0)
            findings.Add(new Finding
            {
                Severity = Severity.Info, Category = Categories.Scanner,
                Title = "Detailed drive health (temperature, wear, errors) needs admin rights",
                Detail = "Basic drive health was checked. SMART counters such as temperature, SSD wear and read errors need administrator rights.",
                Recommendation = "Restart as administrator for the full drive report.",
            });

        // Windows installed on a hard drive?
        try
        {
            var sysLetter = Path.GetPathRoot(Environment.SystemDirectory)![0];
            var part = Wmi.TryQuery("SELECT DiskNumber, DriveLetter FROM MSFT_Partition", StorageNs)?
                .FirstOrDefault(p => (char)p.Get<ushort>("DriveLetter") == sysLetter);
            var sysDisk = part is null ? null : disks.FirstOrDefault(d => d.Str("DeviceId") == part.Get<uint>("DiskNumber").ToString());
            if (sysDisk is not null && sysDisk.Get<ushort>("MediaType") == 3)
                findings.Add(new Finding
                {
                    Severity = Severity.Warning, Category = Categories.Storage,
                    Title = "Windows is installed on a mechanical hard drive",
                    Detail = $"Your system drive ({sysDisk.Str("FriendlyName")}) is a spinning hard drive. This is the most common cause of slow boot, slow app launches, and general sluggishness.",
                    Recommendation = "Moving Windows to an SSD is the single biggest speed upgrade for this PC.",
                    Source = "MSFT_PhysicalDisk.MediaType",
                });
        }
        catch { }

        // TRIM
        var trim = Reg.GetInt(RegistryHive.LocalMachine, @"SYSTEM\CurrentControlSet\Control\FileSystem", "DisableDeleteNotify");
        if (anySsd && trim == 1)
            findings.Add(new Finding
            {
                Severity = Severity.Warning, Category = Categories.Storage,
                Title = "TRIM is disabled for SSDs",
                Detail = "TRIM lets SSDs keep their write speed up over time. It is turned off on this PC.",
                Recommendation = "In an admin terminal: 'fsutil behavior set DisableDeleteNotify 0' re-enables it. HealthLens never changes this for you.",
                Source = @"HKLM\SYSTEM\CurrentControlSet\Control\FileSystem\DisableDeleteNotify",
            });

        // Free space
        foreach (var drive in DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed && d.IsReady))
        {
            double free = drive.AvailableFreeSpace, total = drive.TotalSize;
            var pct = free / total * 100;
            var isSys = string.Equals(drive.Name, Path.GetPathRoot(Environment.SystemDirectory), StringComparison.OrdinalIgnoreCase);
            Severity? sev = pct < 5 || (isSys && free < 5L * 1024 * 1024 * 1024) ? Severity.Critical
                          : pct < 10 || (isSys && free < 20L * 1024 * 1024 * 1024) ? Severity.Warning : null;
            if (sev is null) continue;
            findings.Add(new Finding
            {
                Severity = sev.Value, Category = Categories.Storage,
                Title = $"Drive {drive.Name.TrimEnd('\\')} is almost full ({pct:0}% free)",
                Detail = $"{drive.Name}{(string.IsNullOrWhiteSpace(drive.VolumeLabel) ? "" : $" ({drive.VolumeLabel})")} has {Fmt.Bytes(free)} free of {Fmt.Bytes(total)}." +
                         (isSys ? " A full system drive breaks Windows Update, slows the PC down, and can cause crashes." : ""),
                Recommendation = "Use Settings > System > Storage (Storage Sense / Cleanup recommendations) or uninstall unused apps and games.",
                Source = "DriveInfo",
            });
        }

        // Drive hardware health is reported on its own, even when a drive is low on space.
        if (healthy.Count > 0)
            findings.Add(new Finding
            {
                Severity = Severity.Good, Category = Categories.Storage,
                Title = healthy.Count == disks.Count
                    ? $"All {Fmt.Plural(healthy.Count, "drive")} report healthy hardware"
                    : $"{Fmt.Plural(healthy.Count, "drive")} report healthy hardware",
                Detail = "Windows reports no hardware health problems for these drives." +
                         (reliability.Count > 0 ? " Temperature, wear and power-on time come from the drives' own counters." : ""),
                Evidence = healthy,
            });
        return findings;
    }
}
