using System.Net;
using System.Runtime.InteropServices;

namespace HealthLens.Core.Monitoring;

/// <summary>One TCP connection or UDP endpoint and the process that owns it.</summary>
public sealed record NetConnection(string Protocol, string Local, string Remote, string State, int Pid);

/// <summary>Reads the system's TCP and UDP tables (the same data as 'netstat -ano'). Read-only.</summary>
public static class NetConnections
{
    private const int AF_INET = 2, AF_INET6 = 23;
    private const int TCP_TABLE_OWNER_PID_ALL = 5, UDP_TABLE_OWNER_PID = 1;

    private static readonly string[] TcpStates =
    {
        "?", "Closed", "Listening", "SYN sent", "SYN received", "Established", "FIN wait 1", "FIN wait 2",
        "Close wait", "Closing", "Last ACK", "Time wait", "Delete TCB",
    };

    public static List<NetConnection> All()
    {
        var list = new List<NetConnection>();
        try { ReadTcp(list, AF_INET); } catch { }
        try { ReadTcp(list, AF_INET6); } catch { }
        try { ReadUdp(list, AF_INET); } catch { }
        try { ReadUdp(list, AF_INET6); } catch { }
        return list;
    }

    private delegate uint TableFn(IntPtr table, ref int size, bool order, int family, int tableClass, int reserved);

    private static void WithTable(TableFn fn, int family, int tableClass, Action<IntPtr, int> read)
    {
        int size = 0;
        fn(IntPtr.Zero, ref size, false, family, tableClass, 0);
        if (size <= 0) return;
        for (int attempt = 0; attempt < 3; attempt++)
        {
            var buf = Marshal.AllocHGlobal(size);
            try
            {
                var rc = fn(buf, ref size, false, family, tableClass, 0);
                if (rc == 122) continue; // ERROR_INSUFFICIENT_BUFFER: the table grew, retry with the new size
                if (rc != 0) return;
                var count = Marshal.ReadInt32(buf);
                read(buf + 4, count);
                return;
            }
            finally { Marshal.FreeHGlobal(buf); }
        }
    }

    private static int Port(int raw) => ((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF);

    private static string V4(int addr, int port) => $"{new IPAddress((uint)addr)}:{port}";

    private static string V6(IntPtr p, int port)
    {
        var bytes = new byte[16];
        Marshal.Copy(p, bytes, 0, 16);
        return $"[{new IPAddress(bytes)}]:{port}";
    }

    private static void ReadTcp(List<NetConnection> list, int family)
    {
        WithTable(Native.GetExtendedTcpTable, family, TCP_TABLE_OWNER_PID_ALL, (rows, count) =>
        {
            for (int i = 0; i < count; i++)
            {
                if (family == AF_INET)
                {
                    var r = rows + i * 24; // state, localAddr, localPort, remoteAddr, remotePort, pid
                    var state = Marshal.ReadInt32(r);
                    list.Add(new NetConnection("TCP",
                        V4(Marshal.ReadInt32(r, 4), Port(Marshal.ReadInt32(r, 8))),
                        state == 2 ? "" : V4(Marshal.ReadInt32(r, 12), Port(Marshal.ReadInt32(r, 16))),
                        State(state), Marshal.ReadInt32(r, 20)));
                }
                else
                {
                    var r = rows + i * 56; // local[16], scope, port, remote[16], scope, port, state, pid
                    var state = Marshal.ReadInt32(r, 48);
                    list.Add(new NetConnection("TCPv6",
                        V6(r, Port(Marshal.ReadInt32(r, 20))),
                        state == 2 ? "" : V6(r + 24, Port(Marshal.ReadInt32(r, 44))),
                        State(state), Marshal.ReadInt32(r, 52)));
                }
            }
        });
    }

    private static void ReadUdp(List<NetConnection> list, int family)
    {
        WithTable(Native.GetExtendedUdpTable, family, UDP_TABLE_OWNER_PID, (rows, count) =>
        {
            for (int i = 0; i < count; i++)
            {
                if (family == AF_INET)
                {
                    var r = rows + i * 12; // localAddr, localPort, pid
                    list.Add(new NetConnection("UDP", V4(Marshal.ReadInt32(r), Port(Marshal.ReadInt32(r, 4))), "", "Open", Marshal.ReadInt32(r, 8)));
                }
                else
                {
                    var r = rows + i * 28; // local[16], scope, port, pid
                    list.Add(new NetConnection("UDPv6", V6(r, Port(Marshal.ReadInt32(r, 20))), "", "Open", Marshal.ReadInt32(r, 24)));
                }
            }
        });
    }

    private static string State(int s) => s >= 0 && s < TcpStates.Length ? TcpStates[s] : s.ToString();
}
