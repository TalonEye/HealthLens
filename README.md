# HealthLens

A **read-only** Windows health scanner. It reads the PC's logs, crash reports and hardware data, then explains in plain English what is broken or set up poorly. **It never changes a setting.** Every recommendation is something *you* choose to do.

## What it checks

| Area | Sources |
|---|---|
| **Event logs** | Deep analysis of System & Application logs with a built-in knowledge base (BSODs, Kernel-Power 41, WHEA hardware errors, disk/NTFS errors, GPU driver resets, service crashes, failed updates…). It tallies **every** event-log channel on the PC (1,000+). It also counts failed sign-ins in the Security log when run as admin. |
| **Windows text logs** | `setupapi.dev.log` (failed driver installs), `SoftwareDistribution\ReportingEvents.log` (updates that failed and haven't installed since, with error codes explained), `Logs\DISM\dism.log` (servicing errors, damaged component store), Panther `setuperr.log` (failed or rolled-back Windows upgrades). Windows Update's `.etl` traces aren't decoded because they need Microsoft's private format files; `ReportingEvents.log` holds the same install results. |
| **Program logs** | Every `*.log` file (and `*.txt` in log folders) changed within the scan window under ProgramData, AppData (Local, Roaming, LocalLow), `C:\Windows\Logs` and `System32\LogFiles`. It reads the last 512 KB of each, counts error/fatal/crash lines per program, and lists the noisiest. Lines tagged as warning/info, settings like `panic=10`, JSON data and lines older than the window are ignored. Cache folders are skipped, and the scan stops after 90 seconds or 4,000 files. |
| **Crashes** | Minidumps (reads the stop code straight from the dump header), `MEMORY.DMP`, LiveKernelReports (GPU/USB hangs), Windows Error Reporting archives, CBS.log system-file corruption, the Reliability Monitor score, and per-app crash/hang grouping. |
| **Storage** | Drive health, SMART failure prediction, temperature, SSD wear and uncorrectable errors (admin only), low free space, Windows on an HDD, TRIM disabled. |
| **Memory** | Amount, current usage, XMP/EXPO likely disabled (compares the kit's part-number speed with the actual speed), single-channel, mixed kits, page file. |
| **CPU / thermals** | Firmware/thermal performance limiting, ACPI thermal zones. |
| **Graphics** | Missing or outdated GPU driver, monitor running below its max refresh rate or resolution. |
| **Devices** | Device Manager error codes, automatic services that failed. |
| **Power** | Power plan / power mode, laptop battery wear. |
| **Network** | Ethernet stuck at 10/100 Mbps, high packet-error rates. |
| **Windows & security** | Out-of-support Windows version, days since last update, pending reboot, Windows Update disabled, antivirus/firewall/UAC/Secure Boot, SMBv1, Remote Desktop/NLA, plain-text auto-logon password. |
| **Performance** | Uptime, startup programs (including broken entries), Game Mode, GPU scheduling. |

The **Live monitor** tab shows CPU, memory, disk, GPU and network in real time, and lists every running process with its CPU, memory, disk I/O, GPU, open connections, threads and handles. Click a process to see:

- **What it's using right now**: its share of the CPU, how much of your RAM it holds, disk read/write rates, its busiest GPU engine and video memory, and its network connections.
- **What it's holding in memory**: a walk of its address space, split into heaps & private data, program code (EXE & DLLs), mapped files & shared memory, and thread stacks, with committed vs reserved sizes. It also lists the largest loaded modules and mapped files.
- Its busiest threads, open TCP/UDP connections, file path, command line, parent process, user, elevation and start time.

Processes are opened with query/read rights only. Some system processes reveal less unless HealthLens runs as administrator. Windows doesn't expose per-process network bandwidth without kernel tracing, so the app shows each process's connections instead.

The **Live events** tab watches the System and Application logs and translates new problems as soon as Windows records them.

**History:** every scan is saved to `%LOCALAPPDATA%\HealthLens\History` (the newest 100 are kept). The History tab shows the health score over time, and lists what is new, worse or fixed since the previous scan. New problems also get a NEW badge on the Findings tab.

## Download

Get `HealthLens.exe` from the [latest release](https://github.com/TalonEye/HealthLens/releases/latest) and double-click it. You don't need to install it or .NET (Windows 10/11, 64-bit). The exe isn't code-signed yet, so SmartScreen may ask you to confirm the first time (**More info → Run anyway**).

## Build a release

```powershell
.\publish.ps1
```

This writes the single-file `HealthLens.exe` and `HealthLens-cli.exe` to `dist\`. Pushing a version tag (`git tag v0.2.0; git push origin v0.2.0`) makes GitHub Actions build both and attach them to a GitHub Release.

## Run from source

Requires the .NET 8 SDK (or newer) on Windows 10/11.

```powershell
dotnet run --project src\HealthLens.App
```

Click **Restart as administrator** in the app for the complete scan. Some sources, such as the Security log, crash dumps, SMART counters and temperature sensors, can only be read by an administrator.

Headless / scripted scan:

```powershell
dotnet run --project src\HealthLens.Cli -- --days 14 --html report.html
```

Add `--no-history` to skip saving the scan. To see what one process is using (memory map, modules, threads, connections):

```powershell
dotnet run --project src\HealthLens.Cli -- --inspect explorer
```

## Layout

```
src/HealthLens.Core   scan engine, checks, knowledge bases, live monitor, report export
src/HealthLens.App    WPF desktop UI
src/HealthLens.Cli    console runner (text + HTML report)
```

To add a check, implement `IDiagnosticCheck` (in `Models.cs`) and register it in `ScanEngine.DefaultChecks()`. Checks must stay read-only: open registry keys with `writable: false`, open files with `FileAccess.Read`, and use WMI queries only (no method calls).
