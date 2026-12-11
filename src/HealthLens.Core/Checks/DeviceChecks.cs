using System.Net.NetworkInformation;
using System.Runtime.InteropServices;
using HealthLens.Core.Util;

namespace HealthLens.Core.Checks;

/// <summary>Devices with errors in Device Manager.</summary>
public sealed class DeviceManagerCheck : IDiagnosticCheck
{
    public string Name => "Device Manager problems";
    public string Category => Categories.Devices;

    private static readonly Dictionary<uint, string> Codes = new()
    {
        [1] = "isn't configured correctly", [3] = "driver may be corrupted", [10] = "cannot start",
        [12] = "can't find enough free resources", [14] = "needs a restart to work", [18] = "drivers need reinstalling",
        [19] = "has corrupted registry configuration", [21] = "is being removed", [22] = "is disabled",
        [28] = "has no driver installed", [29] = "is disabled in firmware",
        [31] = "isn't working properly (driver failed to load)", [32] = "driver service is disabled",
        [37] = "driver failed to initialise", [39] = "driver is corrupted or missing", [43] = "was stopped because it reported problems",
        [48] = "driver was blocked for compatibility", [52] = "driver isn't digitally signed",
    };

    public IEnumerable<Finding> Run(ScanContext ctx, CancellationToken ct)
    {
        var bad = Wmi.Query("SELECT Name, PNPClass, ConfigManagerErrorCode, DeviceID FROM Win32_PnPEntity WHERE ConfigManagerErrorCode <> 0");
        var list = new List<Finding>();
        foreach (var d in bad)
        {
            var code = d.Get<uint>("ConfigManagerErrorCode");
            if (code is 45 or 24) continue; // disconnected/absent devices: not a fault
            var name = d.Str("Name") is { Length: > 0 } n ? n : d.Str("DeviceID");
            var what = Codes.GetValueOrDefault(code, $"has a problem (code {code})");
            list.Add(new Finding
            {
                Severity = code is 22 or 29 ? Severity.Info : Severity.Warning,
                Category = Categories.Devices,
                Title = $"{name} {what}",
                Detail = $"Device Manager reports error code {code} for '{name}'" +
                         (string.IsNullOrWhiteSpace(d.Str("PNPClass")) ? "." : $" ({d.Str("PNPClass")})."),
                Recommendation = code switch
                {
                    22 or 29 => "Disabled devices are usually intentional. Enable it in Device Manager (or the BIOS) if you need it.",
                    28 => "Install the driver from the device or PC manufacturer, or check Windows Update > Advanced options > Optional updates.",
                    43 => "Unplug and replug the device. For GPUs, code 43 can also mean a hardware fault or driver crash; clean-install the driver.",
                    14 => "Restart the PC.",
                    _ => "Update or reinstall the driver for this device from the manufacturer's website.",
                },
                Evidence = { d.Str("DeviceID") },
                Source = "Win32_PnPEntity",
            });
        }
        if (list.Count == 0)
            list.Add(new Finding { Severity = Severity.Good, Category = Categories.Devices, Title = "All devices are working", Detail = "No devices report errors in Device Manager." });
        return list;
    }
}

/// <summary>GPU driver presence/age and monitor refresh rate / resolution.</summary>
public sealed class GraphicsCheck : IDiagnosticCheck
{
    public string Name => "Graphics & displays";
    public string Category => Categories.Graphics;

    public IEnumerable<Finding> Run(ScanContext ctx, CancellationToken ct)
    {
        var findings = new List<Finding>();
        foreach (var gpu in Wmi.Query("SELECT Name, DriverVersion, DriverDate FROM Win32_VideoController"))
        {
            var name = gpu.Str("Name");
            if (name.Contains("Microsoft Basic Display", StringComparison.OrdinalIgnoreCase))
            {
                findings.Add(new Finding
                {
                    Severity = Severity.Critical, Category = Categories.Graphics,
                    Title = "No graphics driver installed",
                    Detail = "Windows is using the 'Microsoft Basic Display Adapter', a fallback with no hardware acceleration. Games, video and even the desktop will perform badly.",
                    Recommendation = "Install the driver from NVIDIA, AMD, Intel, or your PC manufacturer.",
                    Source = "Win32_VideoController",
                });
                continue;
            }
            if (name.Contains("Remote", StringComparison.OrdinalIgnoreCase) || name.Contains("Virtual", StringComparison.OrdinalIgnoreCase) || name.Contains("Parsec", StringComparison.OrdinalIgnoreCase)) continue;

            if (gpu.CimDate("DriverDate") is { } dd && (DateTime.Now - dd).TotalDays > 365)
            {
                var isDedicated = name.Contains("NVIDIA", StringComparison.OrdinalIgnoreCase) || name.Contains("Radeon", StringComparison.OrdinalIgnoreCase) || name.Contains("Arc", StringComparison.OrdinalIgnoreCase);
                findings.Add(new Finding
                {
                    Severity = isDedicated ? Severity.Warning : Severity.Info, Category = Categories.Graphics,
                    Title = $"Graphics driver is {(int)((DateTime.Now - dd).TotalDays / 30)} months old: {name}",
                    Detail = $"Driver version {gpu.Str("DriverVersion")} dated {dd:yyyy-MM-dd}. Old drivers miss game fixes, performance improvements and crash fixes.",
                    Recommendation = name.Contains("NVIDIA", StringComparison.OrdinalIgnoreCase) ? "Update from nvidia.com or the NVIDIA app."
                                   : name.Contains("Radeon", StringComparison.OrdinalIgnoreCase) || name.Contains("AMD", StringComparison.OrdinalIgnoreCase) ? "Update from amd.com/support (AMD Software: Adrenalin)."
                                   : "Update from Intel or your PC manufacturer's support page.",
                    Source = "Win32_VideoController.DriverDate",
                });
            }
        }

        foreach (var disp in Display.Enumerate())
        {
            if (disp.MaxHzAtCurrentRes > disp.CurrentHz + 5 && disp.MaxHzAtCurrentRes >= 75)
                findings.Add(new Finding
                {
                    Severity = Severity.Warning, Category = Categories.Graphics,
                    Title = $"Monitor running at {disp.CurrentHz} Hz but supports {disp.MaxHzAtCurrentRes} Hz",
                    Detail = $"{disp.DeviceString} ({disp.Width}×{disp.Height}) is set to {disp.CurrentHz} Hz. You're missing out on the smoother motion your monitor supports.",
                    Recommendation = $"Settings > System > Display > Advanced display > Choose a refresh rate: select {disp.MaxHzAtCurrentRes} Hz. If it isn't offered, check the cable (use DisplayPort or HDMI 2.0+).",
                    Source = $"EnumDisplaySettings ({disp.DeviceName})",
                });
            if (disp.NativeWidth > 0 && (disp.Width < disp.NativeWidth || disp.Height < disp.NativeHeight))
                findings.Add(new Finding
                {
                    Severity = Severity.Info, Category = Categories.Graphics,
                    Title = $"Display set below its maximum resolution ({disp.Width}×{disp.Height} of {disp.NativeWidth}×{disp.NativeHeight})",
                    Detail = $"{disp.DeviceString} is not running at the highest resolution it offers. Text may look blurry.",
                    Recommendation = "Settings > System > Display > Display resolution: choose the '(Recommended)' option, and use Scale to make things larger instead.",
                    Source = $"EnumDisplaySettings ({disp.DeviceName})",
                });
        }

        if (findings.Count == 0)
            findings.Add(new Finding { Severity = Severity.Good, Category = Categories.Graphics, Title = "Graphics drivers and displays look good", Detail = "Graphics drivers are installed and recent, and displays use their best refresh rate and resolution." });
        return findings;
    }
}

internal static class Display
{
    public sealed record Info(string DeviceName, string DeviceString, int Width, int Height, int CurrentHz, int MaxHzAtCurrentRes, int NativeWidth, int NativeHeight);

    public static List<Info> Enumerate()
    {
        var list = new List<Info>();
        try
        {
            for (uint i = 0; i < 32; i++)
            {
                var dd = new DISPLAY_DEVICE { cb = Marshal.SizeOf<DISPLAY_DEVICE>() };
                if (!EnumDisplayDevices(null, i, ref dd, 0)) break;
                if ((dd.StateFlags & 0x1) == 0) continue; // not attached to the desktop

                var cur = new DEVMODE { dmSize = (short)Marshal.SizeOf<DEVMODE>() };
                if (!EnumDisplaySettings(dd.DeviceName, -1, ref cur)) continue;

                int maxHz = cur.dmDisplayFrequency, nw = 0, nh = 0;
                var m = new DEVMODE { dmSize = (short)Marshal.SizeOf<DEVMODE>() };
                for (int mode = 0; EnumDisplaySettings(dd.DeviceName, mode, ref m); mode++)
                {
                    if (m.dmPelsWidth == cur.dmPelsWidth && m.dmPelsHeight == cur.dmPelsHeight && m.dmDisplayFrequency > maxHz)
                        maxHz = m.dmDisplayFrequency;
                    if ((long)m.dmPelsWidth * m.dmPelsHeight > (long)nw * nh) { nw = m.dmPelsWidth; nh = m.dmPelsHeight; }
                }

                var mon = new DISPLAY_DEVICE { cb = Marshal.SizeOf<DISPLAY_DEVICE>() };
                var label = EnumDisplayDevices(dd.DeviceName, 0, ref mon, 0) && !string.IsNullOrWhiteSpace(mon.DeviceString) ? mon.DeviceString : dd.DeviceString;
                list.Add(new Info(dd.DeviceName, label, cur.dmPelsWidth, cur.dmPelsHeight, cur.dmDisplayFrequency, maxHz, nw, nh));
            }
        }
        catch { }
        return list;
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern bool EnumDisplayDevices(string? lpDevice, uint iDevNum, ref DISPLAY_DEVICE lpDisplayDevice, uint dwFlags);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern bool EnumDisplaySettings(string deviceName, int modeNum, ref DEVMODE devMode);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct DISPLAY_DEVICE
    {
        public int cb;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string DeviceName;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string DeviceString;
        public int StateFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string DeviceID;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 128)] public string DeviceKey;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct DEVMODE
    {
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string dmDeviceName;
        public short dmSpecVersion, dmDriverVersion, dmSize, dmDriverExtra;
        public int dmFields, dmPositionX, dmPositionY, dmDisplayOrientation, dmDisplayFixedOutput;
        public short dmColor, dmDuplex, dmYResolution, dmTTOption, dmCollate;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string dmFormName;
        public short dmLogPixels;
        public int dmBitsPerPel, dmPelsWidth, dmPelsHeight, dmDisplayFlags, dmDisplayFrequency;
        public int dmICMMethod, dmICMIntent, dmMediaType, dmDitherType, dmReserved1, dmReserved2, dmPanningWidth, dmPanningHeight;
    }
}

/// <summary>Network adapter link speed and packet errors.</summary>
public sealed class NetworkCheck : IDiagnosticCheck
{
    public string Name => "Network adapters";
    public string Category => Categories.Network;

    public IEnumerable<Finding> Run(ScanContext ctx, CancellationToken ct)
    {
        var findings = new List<Finding>();
        var active = NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up
                        && n.NetworkInterfaceType is not (NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel)
                        && !n.Description.Contains("Virtual", StringComparison.OrdinalIgnoreCase)
                        && !n.Description.Contains("Hyper-V", StringComparison.OrdinalIgnoreCase)
                        && !n.Description.Contains("VPN", StringComparison.OrdinalIgnoreCase)
                        && !n.Description.Contains("Bluetooth", StringComparison.OrdinalIgnoreCase))
            .ToList();

        if (active.Count == 0)
            findings.Add(new Finding
            {
                Severity = Severity.Warning, Category = Categories.Network,
                Title = "No active network connection",
                Detail = "No physical network adapter is currently connected.",
                Recommendation = "Check your cable or Wi-Fi connection.",
            });

        foreach (var n in active)
        {
            var mbps = n.Speed / 1_000_000;
            if (n.NetworkInterfaceType == NetworkInterfaceType.Ethernet && mbps is > 0 and <= 100)
                findings.Add(new Finding
                {
                    Severity = Severity.Warning, Category = Categories.Network,
                    Title = $"Wired connection is only {mbps} Mbps",
                    Detail = $"'{n.Description}' negotiated {mbps} Mbps instead of 1000 Mbps or more. This usually means a damaged or old (Cat5) cable, a loose plug, or a 100 Mbps switch/port. It caps your internet speed.",
                    Recommendation = "Try a different Cat5e/Cat6 cable and a different port on your router or switch.",
                    Source = n.Name,
                });

            try
            {
                var s = n.GetIPStatistics();
                long rx = s.UnicastPacketsReceived + s.NonUnicastPacketsReceived, errs = s.IncomingPacketsWithErrors + s.OutgoingPacketsWithErrors;
                if (rx > 10_000 && errs > rx / 100)
                    findings.Add(new Finding
                    {
                        Severity = Severity.Warning, Category = Categories.Network,
                        Title = $"Network errors on {n.Name}",
                        Detail = $"{errs:N0} packet errors out of {rx:N0} received packets since boot. This points to a bad cable, interference or a driver problem.",
                        Recommendation = n.NetworkInterfaceType == NetworkInterfaceType.Wireless80211 ? "Move closer to the router or use the 5 GHz band, and update the Wi-Fi driver." : "Replace the network cable and update the network driver.",
                        Source = n.Name,
                    });
            }
            catch { }
        }

        if (findings.Count == 0)
            findings.Add(new Finding
            {
                Severity = Severity.Good, Category = Categories.Network,
                Title = "Network adapters look healthy",
                Detail = "Active network connections have good link speed and no unusual error rates.",
                Evidence = active.Select(n => $"{n.Name}: {n.Description} @ {n.Speed / 1_000_000} Mbps").ToList(),
            });
        return findings;
    }
}
