using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;

namespace TinyAV.Core.Scanners;

public sealed record TcpConnectionInfo(int Pid, string LocalAddress, int LocalPort, string RemoteAddress, int RemotePort, string State)
{
    public string RemoteEndpoint => $"{RemoteAddress}:{RemotePort} ({State})";
}

public sealed record ProcessNetEntry(
    int Pid,
    string Name,
    string? ExePath,
    bool Signed,
    string? Signer,
    List<TcpConnectionInfo> ExternalTcp);

/// <summary>Liệt kê nhanh tiến trình đang chạy, trạng thái chữ ký số và kết nối TCP ra ngoài qua GetExtendedTcpTable.</summary>
public static class ProcessNetInspector
{
    private const int AfInet = 2;
    private const int AfInet6 = 23;
    private const int TcpTableOwnerPidAll = 5;

    [DllImport("iphlpapi.dll", SetLastError = true)]
    private static extern uint GetExtendedTcpTable(IntPtr pTcpTable, ref int dwOutBufLen, bool sort, int ipVersion, int tblClass, uint reserved = 0);

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCPROW_OWNER_PID
    {
        public uint state;
        public uint localAddr;
        public byte localPort1, localPort2, localPort3, localPort4;
        public uint remoteAddr;
        public byte remotePort1, remotePort2, remotePort3, remotePort4;
        public int owningPid;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MIB_TCP6ROW_OWNER_PID
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)] public byte[] localAddr;
        public uint localScopeId;
        public byte localPort1, localPort2, localPort3, localPort4;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 16)] public byte[] remoteAddr;
        public uint remoteScopeId;
        public byte remotePort1, remotePort2, remotePort3, remotePort4;
        public uint state;
        public int owningPid;
    }

    private static string StateName(uint s) => s switch
    {
        1 => "Closed",
        2 => "Listen",
        3 => "SynSent",
        4 => "SynRcvd",
        5 => "Established",
        6 => "FinWait1",
        7 => "FinWait2",
        8 => "CloseWait",
        9 => "Closing",
        10 => "LastAck",
        11 => "TimeWait",
        12 => "DeleteTcb",
        _ => s.ToString()
    };

    private static int Port(byte b1, byte b2) => (b1 << 8) | b2;

    public static bool IsExternalIp(IPAddress ip)
    {
        if (IPAddress.IsLoopback(ip)) return false;
        if (ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any)) return false;
        return true;
    }

    public static List<TcpConnectionInfo> GetExternalTcpConnections()
    {
        var list = new List<TcpConnectionInfo>();
        ReadTcpTable(AfInet, list);
        ReadTcpTable(AfInet6, list);
        return list;
    }

    private static void ReadTcpTable(int af, List<TcpConnectionInfo> list)
    {
        int size = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref size, false, af, TcpTableOwnerPidAll);
        if (size <= 0) return;

        IntPtr buf = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedTcpTable(buf, ref size, false, af, TcpTableOwnerPidAll) != 0) return;
            int count = Marshal.ReadInt32(buf);
            IntPtr rowPtr = IntPtr.Add(buf, 4);

            if (af == AfInet)
            {
                int rowSize = Marshal.SizeOf<MIB_TCPROW_OWNER_PID>();
                for (int i = 0; i < count; i++)
                {
                    var r = Marshal.PtrToStructure<MIB_TCPROW_OWNER_PID>(rowPtr);
                    rowPtr = IntPtr.Add(rowPtr, rowSize);
                    int rPort = Port(r.remotePort1, r.remotePort2);
                    if (rPort <= 0) continue;
                    var remoteIp = new IPAddress(r.remoteAddr);
                    if (!IsExternalIp(remoteIp)) continue;
                    var localIp = new IPAddress(r.localAddr);
                    int lPort = Port(r.localPort1, r.localPort2);
                    list.Add(new TcpConnectionInfo(r.owningPid, localIp.ToString(), lPort, remoteIp.ToString(), rPort, StateName(r.state)));
                }
            }
            else
            {
                int rowSize = Marshal.SizeOf<MIB_TCP6ROW_OWNER_PID>();
                for (int i = 0; i < count; i++)
                {
                    var r = Marshal.PtrToStructure<MIB_TCP6ROW_OWNER_PID>(rowPtr);
                    rowPtr = IntPtr.Add(rowPtr, rowSize);
                    int rPort = Port(r.remotePort1, r.remotePort2);
                    if (rPort <= 0 || r.remoteAddr == null) continue;
                    var remoteIp = new IPAddress(r.remoteAddr);
                    if (!IsExternalIp(remoteIp)) continue;
                    var localIp = new IPAddress(r.localAddr ?? new byte[16]);
                    int lPort = Port(r.localPort1, r.localPort2);
                    list.Add(new TcpConnectionInfo(r.owningPid, localIp.ToString(), lPort, remoteIp.ToString(), rPort, StateName(r.state)));
                }
            }
        }
        catch { }
        finally { Marshal.FreeHGlobal(buf); }
    }

    public static List<ProcessNetEntry> Snapshot()
    {
        var tcpByPid = GetExternalTcpConnections()
            .GroupBy(c => c.Pid)
            .ToDictionary(g => g.Key, g => g.ToList());

        var sigCache = new Dictionary<string, (bool Valid, string? Signer)>(StringComparer.OrdinalIgnoreCase);
        var entries = new List<ProcessNetEntry>();

        foreach (var p in Process.GetProcesses())
        {
            try
            {
                if (p.Id <= 4) continue;
                string? exe = null;
                try { exe = p.MainModule?.FileName; } catch { }

                bool signed = false;
                string? signer = null;
                if (!string.IsNullOrEmpty(exe) && File.Exists(exe))
                {
                    if (!sigCache.TryGetValue(exe!, out var sig))
                    {
                        sig = SignatureVerifier.Verify(exe!);
                        sigCache[exe!] = sig;
                    }
                    signed = sig.Valid;
                    signer = sig.Signer;
                }

                tcpByPid.TryGetValue(p.Id, out var conns);
                entries.Add(new ProcessNetEntry(p.Id, p.ProcessName, exe, signed, signer, conns ?? new List<TcpConnectionInfo>()));
            }
            catch { }
            finally { p.Dispose(); }
        }

        return entries
            .OrderByDescending(e => !e.Signed && !string.IsNullOrEmpty(e.ExePath) && e.ExternalTcp.Count > 0)
            .ThenByDescending(e => !e.Signed && !string.IsNullOrEmpty(e.ExePath))
            .ThenByDescending(e => e.ExternalTcp.Count > 0)
            .ThenBy(e => e.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }
}
