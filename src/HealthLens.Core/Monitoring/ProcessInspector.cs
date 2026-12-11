using System.Diagnostics;
using System.Security.Principal;
using System.Text;
using HealthLens.Core.Util;
using Microsoft.Win32.SafeHandles;

namespace HealthLens.Core.Monitoring;

/// <summary>One kind of memory in a process's address space (code, mapped files, stacks, heaps...).</summary>
public sealed record MemoryKind(string Kind, string Description, long Committed, long Reserved, int Allocations);

/// <summary>A DLL/EXE image or a memory-mapped file inside a process, and how much memory it occupies.</summary>
public sealed record MappedItem(string Path, long Committed, long Reserved);

public sealed record ThreadInfo(int Id, string State, double CpuSeconds, int Priority);

/// <summary>Everything HealthLens can read about one process. Fields are null when Windows wouldn't allow access.</summary>
public sealed record ProcessDetails(
    int Pid,
    string Name,
    string? Path,
    string? Description,
    string? Company,
    string? Version,
    string? CommandLine,
    int? ParentPid,
    string? ParentName,
    DateTime? Started,
    string? User,
    bool? Elevated,
    string? Priority,
    int GdiObjects,
    int UserObjects,
    long PageFaults,
    long WorkingSet,
    long PeakWorkingSet,
    long PrivateBytes,
    ulong ReadBytes,
    ulong WriteBytes,
    ulong OtherBytes,
    ulong ReadOps,
    ulong WriteOps,
    IReadOnlyList<MemoryKind> Memory,
    IReadOnlyList<MappedItem> Modules,
    IReadOnlyList<MappedItem> MappedFiles,
    long ExecutableCommitted,
    long WritableCommitted,
    long ReadOnlyCommitted,
    long LargestPrivateAllocation,
    IReadOnlyList<ThreadInfo> Threads,
    int ThreadCount,
    IReadOnlyList<NetConnection> Connections,
    string? Limitation);

/// <summary>
/// Reads detailed information about one process on request: identity, memory layout (walks the address space
/// with VirtualQueryEx), loaded modules, mapped files, threads and network connections.
/// Opens the process with query + read rights only; nothing in the process is changed.
/// </summary>
public static class ProcessInspector
{
    private static readonly Lazy<List<(string Device, string Drive)>> DeviceMap = new(() =>
    {
        var map = new List<(string, string)>();
        foreach (var d in DriveInfo.GetDrives())
        {
            var letter = d.Name.TrimEnd('\\');
            var sb = new StringBuilder(512);
            if (Native.QueryDosDevice(letter, sb, sb.Capacity) > 0) map.Add((sb.ToString(), letter));
        }
        return map;
    });

    public static ProcessDetails Inspect(int pid, IReadOnlyList<NetConnection>? connections = null, CancellationToken ct = default)
    {
        string name = "?";
        string? priority = null;
        int threadCount = 0;
        var threads = new List<ThreadInfo>();
        try
        {
            using var p = Process.GetProcessById(pid);
            name = p.ProcessName;
            try { priority = p.PriorityClass.ToString(); } catch { }
            try
            {
                threadCount = p.Threads.Count;
                foreach (ProcessThread t in p.Threads)
                {
                    double cpuSec = 0;
                    try { cpuSec = t.TotalProcessorTime.TotalSeconds; } catch { }
                    string state;
                    try { state = t.ThreadState == System.Diagnostics.ThreadState.Wait ? $"Waiting ({t.WaitReason})" : t.ThreadState.ToString(); }
                    catch { state = "?"; }
                    int prio = 0;
                    try { prio = t.CurrentPriority; } catch { }
                    threads.Add(new ThreadInfo(t.Id, state, cpuSec, prio));
                }
            }
            catch { }
        }
        catch (ArgumentException) { return Gone(pid); }

        // ---- Identity (WMI query for command line / parent / start time) ----
        string? cmd = null; int? parent = null; DateTime? started = null;
        var w = Wmi.TryQuery($"SELECT CommandLine, ParentProcessId, CreationDate FROM Win32_Process WHERE ProcessId = {pid}")?.FirstOrDefault();
        if (w is not null)
        {
            cmd = w.Str("CommandLine") is { Length: > 0 } c ? c : null;
            parent = (int?)w.Get<uint>("ParentProcessId");
            started = w.CimDate("CreationDate");
        }
        string? parentName = null;
        if (parent is > 0)
            try { using var pp = Process.GetProcessById(parent.Value); parentName = pp.ProcessName; } catch { parentName = "(no longer running)"; }

        string? path = null, user = null, limitation = null;
        bool? elevated = null;
        int gdi = 0, usr = 0;
        long faults = 0, ws = 0, peakWs = 0, priv = 0;
        Native.IO_COUNTERS io = default;

        using (var h = Native.Open(pid, Native.PROCESS_QUERY_LIMITED_INFORMATION))
        {
            if (h is null) limitation = "Windows protects this process, so only basic information is available.";
            else
            {
                var sb = new StringBuilder(1024);
                uint size = (uint)sb.Capacity;
                if (Native.QueryFullProcessImageName(h, 0, sb, ref size)) path = sb.ToString();
                Native.GetProcessIoCounters(h, out io);
                (user, elevated) = TokenInfo(h);
                gdi = (int)Native.GetGuiResources(h, 0);
                usr = (int)Native.GetGuiResources(h, 1);
                if (Native.GetProcessMemoryInfo(h, out var mc, (uint)System.Runtime.InteropServices.Marshal.SizeOf<Native.PROCESS_MEMORY_COUNTERS_EX>()))
                {
                    faults = mc.PageFaultCount;
                    ws = (long)(ulong)mc.WorkingSetSize;
                    peakWs = (long)(ulong)mc.PeakWorkingSetSize;
                    priv = (long)(ulong)mc.PrivateUsage;
                }
            }
        }

        string? desc = null, company = null, version = null;
        if (path is not null && File.Exists(path))
        {
            try
            {
                var vi = FileVersionInfo.GetVersionInfo(path);
                desc = string.IsNullOrWhiteSpace(vi.FileDescription) ? null : vi.FileDescription;
                company = string.IsNullOrWhiteSpace(vi.CompanyName) ? null : vi.CompanyName;
                version = string.IsNullOrWhiteSpace(vi.FileVersion) ? null : vi.FileVersion;
            }
            catch { }
        }

        // ---- Memory map ----
        var map = MemoryMap(pid, ct);
        if (map is null && limitation is null) limitation = "The memory map needs administrator rights for this process.";

        var conns = (connections ?? NetConnections.All()).Where(c => c.Pid == pid)
            .OrderBy(c => c.State == "Listening" ? 1 : 0).ThenBy(c => c.Protocol).ToList();

        return new ProcessDetails(pid, name, path, desc, company, version, cmd, parent, parentName, started, user, elevated, priority,
            gdi, usr, faults, ws, peakWs, priv, io.ReadTransferCount, io.WriteTransferCount, io.OtherTransferCount, io.ReadOperationCount, io.WriteOperationCount,
            map?.Kinds ?? Array.Empty<MemoryKind>(), map?.Modules ?? Array.Empty<MappedItem>(), map?.Mapped ?? Array.Empty<MappedItem>(),
            map?.Exec ?? 0, map?.Write ?? 0, map?.ReadOnly ?? 0, map?.LargestPrivate ?? 0,
            threads.OrderByDescending(t => t.CpuSeconds).Take(25).ToList(), threadCount, conns, limitation);
    }

    private static ProcessDetails Gone(int pid) => new(pid, "(exited)", null, null, null, null, null, null, null, null, null, null, null,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, Array.Empty<MemoryKind>(), Array.Empty<MappedItem>(), Array.Empty<MappedItem>(), 0, 0, 0, 0,
        Array.Empty<ThreadInfo>(), 0, Array.Empty<NetConnection>(), "This process has exited.");

    private static (string? User, bool? Elevated) TokenInfo(SafeProcessHandle h)
    {
        if (!Native.OpenProcessToken(h, Native.TOKEN_QUERY, out var token)) return (null, null);
        try
        {
            string? user = null;
            try { using var id = new WindowsIdentity(token); user = id.Name; } catch { }
            bool? elevated = Native.GetTokenInformation(token, 20 /* TokenElevation */, out var e, 4, out _) ? e != 0 : null;
            return (user, elevated);
        }
        finally { Native.CloseHandle(token); }
    }

    private sealed class Alloc
    {
        public uint Type;
        public long Committed, Reserved;
        public bool Guard;
    }

    private sealed record MapResult(IReadOnlyList<MemoryKind> Kinds, IReadOnlyList<MappedItem> Modules, IReadOnlyList<MappedItem> Mapped, long Exec, long Write, long ReadOnly, long LargestPrivate);

    /// <summary>Walks the process's user-mode address space region by region and groups it by what it holds.</summary>
    private static MapResult? MemoryMap(int pid, CancellationToken ct)
    {
        using var h = Native.Open(pid, Native.PROCESS_QUERY_INFORMATION | Native.PROCESS_VM_READ);
        if (h is null) return null;

        var allocs = new Dictionary<long, Alloc>();
        long exec = 0, write = 0, readOnly = 0;
        long addr = 0;
        var mbiSize = (UIntPtr)System.Runtime.InteropServices.Marshal.SizeOf<Native.MEMORY_BASIC_INFORMATION>();
        var sw = Stopwatch.StartNew();
        for (int i = 0; i < 1_000_000; i++)
        {
            if ((i & 1023) == 0 && (ct.IsCancellationRequested || sw.Elapsed.TotalSeconds > 5)) break;
            if (Native.VirtualQueryEx(h, (IntPtr)addr, out var mbi, mbiSize) == UIntPtr.Zero) break;
            var size = (long)(ulong)mbi.RegionSize;
            if (size <= 0) break;
            if (mbi.State != Native.MEM_FREE)
            {
                var key = (long)mbi.AllocationBase;
                if (!allocs.TryGetValue(key, out var a)) allocs[key] = a = new Alloc { Type = mbi.Type };
                if (mbi.State == Native.MEM_COMMIT)
                {
                    a.Committed += size;
                    var prot = mbi.Protect & 0xFF;
                    if (prot is Native.PAGE_EXECUTE or Native.PAGE_EXECUTE_READ or Native.PAGE_EXECUTE_READWRITE or Native.PAGE_EXECUTE_WRITECOPY) exec += size;
                    else if (prot is Native.PAGE_READWRITE or Native.PAGE_WRITECOPY) write += size;
                    else if (prot is Native.PAGE_READONLY) readOnly += size;
                }
                else a.Reserved += size;
                if ((mbi.Protect & Native.PAGE_GUARD) != 0) a.Guard = true;
            }
            var nextAddr = (long)mbi.BaseAddress + size;
            if (nextAddr <= addr) break;
            addr = nextAddr;
        }

        // Group allocations: images (EXE/DLLs), mapped files, thread stacks (private + guard page), other private data.
        var images = new Dictionary<string, (long C, long R)>(StringComparer.OrdinalIgnoreCase);
        var mapped = new Dictionary<string, (long C, long R)>(StringComparer.OrdinalIgnoreCase);
        long stackC = 0, stackR = 0, privC = 0, privR = 0, largest = 0, imgC = 0, imgR = 0, mapC = 0, mapR = 0;
        int stacks = 0, privN = 0, imgN = 0, mapN = 0;
        var nameBuf = new StringBuilder(1024);
        foreach (var (baseAddr, a) in allocs)
        {
            switch (a.Type)
            {
                case Native.MEM_IMAGE:
                case Native.MEM_MAPPED:
                {
                    nameBuf.Clear();
                    var n = Native.GetMappedFileName(h, (IntPtr)baseAddr, nameBuf, (uint)nameBuf.Capacity) > 0
                        ? ToDosPath(nameBuf.ToString())
                        : a.Type == Native.MEM_IMAGE ? "(unnamed image)" : "(shared memory, no file)";
                    var target = a.Type == Native.MEM_IMAGE ? images : mapped;
                    var cur = target.GetValueOrDefault(n);
                    target[n] = (cur.C + a.Committed, cur.R + a.Reserved);
                    if (a.Type == Native.MEM_IMAGE) { imgC += a.Committed; imgR += a.Reserved; imgN++; }
                    else { mapC += a.Committed; mapR += a.Reserved; mapN++; }
                    break;
                }
                default:
                    if (a.Guard) { stackC += a.Committed; stackR += a.Reserved; stacks++; }
                    else { privC += a.Committed; privR += a.Reserved; privN++; largest = Math.Max(largest, a.Committed); }
                    break;
            }
        }

        var kinds = new List<MemoryKind>
        {
            new("Heaps & private data", "Memory the program allocated for its own data (objects, buffers, caches). Only this process can see it.", privC, privR, privN),
            new("Program code (EXE & DLLs)", "The program file and the libraries (DLLs) it has loaded. Shared with other processes using the same files.", imgC, imgR, imgN),
            new("Mapped files & shared memory", "Files opened by mapping them into memory, plus memory shared with other processes (fonts, data files, GPU/IPC buffers).", mapC, mapR, mapN),
            new("Thread stacks", $"Working memory for its {Fmt.Plural(stacks, "thread")} (local variables and call chains).", stackC, stackR, stacks),
        };
        static List<MappedItem> Top(Dictionary<string, (long C, long R)> d) =>
            d.Select(kv => new MappedItem(kv.Key, kv.Value.C, kv.Value.R)).OrderByDescending(m => m.Committed).ThenBy(m => m.Path).ToList();
        return new MapResult(kinds, Top(images), Top(mapped), exec, write, readOnly, largest);
    }

    /// <summary>Turns "\Device\HarddiskVolume3\Windows\x.dll" into "C:\Windows\x.dll".</summary>
    private static string ToDosPath(string device)
    {
        foreach (var (dev, drive) in DeviceMap.Value)
            if (device.StartsWith(dev + "\\", StringComparison.OrdinalIgnoreCase))
                return drive + device[dev.Length..];
        return device;
    }
}
