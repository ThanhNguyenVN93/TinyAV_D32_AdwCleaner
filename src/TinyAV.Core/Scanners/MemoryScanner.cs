using System.Diagnostics;
using System.Runtime.InteropServices;

namespace TinyAV.Core.Scanners;

public sealed record MemoryHit(
    int Pid,
    string ProcessName,
    string? ExePath,
    ulong BaseAddress,
    long RegionSize,
    string Kind,
    bool HasPeHeader);

/// <summary>Quét bộ nhớ tiến trình sống tìm vùng MEM_PRIVATE + PAGE_EXECUTE_READWRITE (dấu hiệu shellcode / reflective DLL injection).</summary>
public static class MemoryScanner
{
    private const uint ProcessQueryInfo = 0x0400;
    private const uint ProcessVmRead = 0x0010;
    private const uint MemCommit = 0x1000;
    private const uint MemPrivate = 0x20000;
    private const uint PageExecuteReadWrite = 0x40;

    private static readonly HashSet<string> JitSkip = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome", "msedge", "firefox", "coccoc", "brave", "opera", "vivaldi",
        "dotnet", "devenv", "code", "node", "java", "javaw",
        "pwsh", "powershell", "tinyav", "tinyav-cli", "tinyav-svc", "testhost"
    };

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, int pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr h);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern UIntPtr VirtualQueryEx(IntPtr hProcess, IntPtr lpAddress, out MEMORY_BASIC_INFORMATION lpBuffer, UIntPtr dwLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool ReadProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, byte[] lpBuffer, int dwSize, out int lpNumberOfBytesRead);

    [StructLayout(LayoutKind.Sequential)]
    private struct MEMORY_BASIC_INFORMATION
    {
        public IntPtr BaseAddress;
        public IntPtr AllocationBase;
        public uint AllocationProtect;
        public IntPtr RegionSize;
        public uint State;
        public uint Protect;
        public uint Type;
    }

    public static bool HasMzHeader(byte[] buf, int len) => len >= 2 && buf[0] == 0x4D && buf[1] == 0x5A;

    public static List<MemoryHit> ScanAll(bool includeJit = false, int maxHitsPerProcess = 5)
    {
        var hits = new List<MemoryHit>();
        int myPid = Process.GetCurrentProcess().Id;
        foreach (var p in Process.GetProcesses())
        {
            try
            {
                if (p.Id <= 4 || p.Id == myPid) continue;
                if (!includeJit && JitSkip.Contains(p.ProcessName)) continue;
                string? exe = null;
                try { exe = p.MainModule?.FileName; } catch { }
                ScanProcess(p.Id, p.ProcessName, exe, hits, maxHitsPerProcess);
            }
            catch { }
            finally { p.Dispose(); }
        }
        var sorted = hits.OrderByDescending(h => h.HasPeHeader).ThenByDescending(h => h.RegionSize).ToList();
        AppLog.Info($"MemoryScanner: quét xong, {sorted.Count} vùng MEM_PRIVATE+RWX đáng ngờ");
        foreach (var hit in sorted.Take(20))
            AppLog.Warn($"  [RAM] {hit.ProcessName} (PID {hit.Pid}) @ 0x{hit.BaseAddress:X} ({hit.RegionSize} bytes) | {hit.Kind} | {hit.ExePath ?? "?"}");
        return sorted;
    }

    public static void ScanProcess(int pid, string name, string? exePath, List<MemoryHit> hits, int maxHits = 5)
    {
        IntPtr h = OpenProcess(ProcessQueryInfo | ProcessVmRead, false, pid);
        if (h == IntPtr.Zero) return;
        try
        {
            ulong addr = 0;
            ulong maxAddr = IntPtr.Size == 8 ? 0x7FFFFFFFFFFFUL : 0x7FFFFFFFUL;
            var mbiSize = (UIntPtr)Marshal.SizeOf<MEMORY_BASIC_INFORMATION>();
            var buf = new byte[256];
            int found = 0;

            while (addr < maxAddr && found < maxHits)
            {
                if (VirtualQueryEx(h, (IntPtr)addr, out var mbi, mbiSize) == UIntPtr.Zero) break;
                long regSize = mbi.RegionSize.ToInt64();
                if (regSize <= 0) break;

                if (mbi.State == MemCommit && mbi.Type == MemPrivate && mbi.Protect == PageExecuteReadWrite && regSize >= 4096)
                {
                    if (ReadProcessMemory(h, mbi.BaseAddress, buf, buf.Length, out int read) && read > 0)
                    {
                        bool hasData = false;
                        for (int i = 0; i < read; i++) if (buf[i] != 0) { hasData = true; break; }
                        if (hasData)
                        {
                            bool mz = HasMzHeader(buf, read);
                            hits.Add(new MemoryHit(pid, name, exePath, (ulong)mbi.BaseAddress.ToInt64(), regSize,
                                mz ? "Private.RWX.PE (Reflective DLL / Hollowing)" : "Private.RWX.Shellcode", mz));
                            found++;
                        }
                    }
                }

                ulong next = (ulong)mbi.BaseAddress.ToInt64() + (ulong)regSize;
                if (next <= addr) break;
                addr = next;
            }
        }
        finally { CloseHandle(h); }
    }
}
