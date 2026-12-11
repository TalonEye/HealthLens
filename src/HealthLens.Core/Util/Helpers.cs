using System.Management;
using System.Security.Principal;
using Microsoft.Win32;

namespace HealthLens.Core.Util;

/// <summary>Read-only WMI helpers.</summary>
public static class Wmi
{
    public static List<ManagementBaseObject> Query(string query, string scope = @"root\cimv2", int timeoutSeconds = 30)
    {
        var list = new List<ManagementBaseObject>();
        using var searcher = new ManagementObjectSearcher(new ManagementScope(scope), new ObjectQuery(query),
            new System.Management.EnumerationOptions { Timeout = TimeSpan.FromSeconds(timeoutSeconds), ReturnImmediately = true, Rewindable = false });
        foreach (var o in searcher.Get()) list.Add(o);
        return list;
    }

    /// <summary>Like Query but returns null instead of throwing (e.g. namespace missing / access denied).</summary>
    public static List<ManagementBaseObject>? TryQuery(string query, string scope = @"root\cimv2", int timeoutSeconds = 30)
    {
        try { return Query(query, scope, timeoutSeconds); }
        catch { return null; }
    }

    public static T? Get<T>(this ManagementBaseObject o, string prop)
    {
        try
        {
            var v = o[prop];
            if (v is null) return default;
            if (v is T t) return t;
            return (T)Convert.ChangeType(v, Nullable.GetUnderlyingType(typeof(T)) ?? typeof(T));
        }
        catch { return default; }
    }

    public static string Str(this ManagementBaseObject o, string prop)
    {
        try { return o[prop]?.ToString()?.Trim() ?? ""; } catch { return ""; }
    }

    public static DateTime? CimDate(this ManagementBaseObject o, string prop)
    {
        var s = o.Str(prop);
        if (string.IsNullOrEmpty(s)) return null;
        try { return ManagementDateTimeConverter.ToDateTime(s); } catch { return null; }
    }
}

/// <summary>Read-only registry helpers (keys are always opened with writable: false).</summary>
public static class Reg
{
    public static object? Get(RegistryHive hive, string path, string name, RegistryView view = RegistryView.Registry64)
    {
        try
        {
            using var root = RegistryKey.OpenBaseKey(hive, view);
            using var key = root.OpenSubKey(path, writable: false);
            return key?.GetValue(name);
        }
        catch { return null; }
    }

    public static int? GetInt(RegistryHive hive, string path, string name)
        => Get(hive, path, name) is int i ? i : null;

    public static bool KeyExists(RegistryHive hive, string path)
    {
        try
        {
            using var root = RegistryKey.OpenBaseKey(hive, RegistryView.Registry64);
            using var key = root.OpenSubKey(path, writable: false);
            return key is not null;
        }
        catch { return false; }
    }

    public static List<(string Name, object? Value)> Values(RegistryHive hive, string path, RegistryView view = RegistryView.Registry64)
    {
        var result = new List<(string, object?)>();
        try
        {
            using var root = RegistryKey.OpenBaseKey(hive, view);
            using var key = root.OpenSubKey(path, writable: false);
            if (key is null) return result;
            foreach (var n in key.GetValueNames()) result.Add((n, key.GetValue(n)));
        }
        catch { }
        return result;
    }
}

public static class Fmt
{
    public static string Bytes(double bytes)
    {
        string[] u = { "B", "KB", "MB", "GB", "TB" };
        int i = 0;
        while (bytes >= 1024 && i < u.Length - 1) { bytes /= 1024; i++; }
        return $"{bytes:0.#} {u[i]}";
    }

    public static string Ago(DateTime t)
    {
        var d = DateTime.Now - t;
        if (d.TotalMinutes < 1) return "just now";
        if (d.TotalHours < 1) return $"{(int)d.TotalMinutes} min ago";
        if (d.TotalDays < 1) return $"{(int)d.TotalHours} h ago";
        return $"{(int)d.TotalDays} days ago";
    }

    public static string Plural(int n, string word) => $"{n} {word}{(n == 1 ? "" : "s")}";
}

public static class Env
{
    public static bool IsElevated()
    {
        using var id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }

    private static readonly Lazy<bool> _portable = new(() =>
    {
        try
        {
            var cs = Wmi.Query("SELECT PCSystemType FROM Win32_ComputerSystem").FirstOrDefault();
            if ((cs?.Get<ushort>("PCSystemType") ?? 0) == 2) return true; // Mobile
            return Wmi.Query("SELECT DeviceID FROM Win32_Battery").Count > 0;
        }
        catch { return false; }
    });

    /// <summary>True for laptops/tablets (has a battery or a mobile system type).</summary>
    public static bool IsPortable => _portable.Value;
}
