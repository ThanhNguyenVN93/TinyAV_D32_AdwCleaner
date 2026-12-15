using System.Diagnostics;
using System.Runtime.InteropServices;
using TinyAV.Core.Scanners;

namespace TinyAV.Core.Behavior;

/// <summary>Tạm dừng (NtSuspendProcess) hoặc tiếp tục tiến trình khi phát hiện dấu hiệu ransomware.</summary>
public static class ProcessContainment
{
    private const uint ProcessSuspendResume = 0x0800;
    private static readonly string[] RiskyDirs = { @"\appdata\", @"\temp\", @"\users\public\", @"\programdata\" };

    public static bool Suspend(int pid)
    {
        var h = OpenProcess(ProcessSuspendResume, false, pid);
        if (h == IntPtr.Zero) return false;
        try { return NtSuspendProcess(h) == 0; }
        finally { CloseHandle(h); }
    }

    public static bool Resume(int pid)
    {
        var h = OpenProcess(ProcessSuspendResume, false, pid);
        if (h == IntPtr.Zero) return false;
        try { return NtResumeProcess(h) == 0; }
        finally { CloseHandle(h); }
    }

    /// <summary>Tìm và tạm dừng các tiến trình không ký vừa khởi chạy từ thư mục rủi ro (ngoại trừ TinyAV & dev tools).</summary>
    public static List<(int Pid, string Name, string Path)> TrySuspendSuspicious(WhitelistManager wl, TimeSpan? maxAge = null)
    {
        var cutoff = DateTime.Now - (maxAge ?? TimeSpan.FromMinutes(3));
        var selfPid = Process.GetCurrentProcess().Id;
        var suspended = new List<(int, string, string)>();

        foreach (var p in Process.GetProcesses())
        {
            try
            {
                if (p.Id <= 4 || p.Id == selfPid) continue;
                var path = p.MainModule?.FileName;
                if (string.IsNullOrEmpty(path)) continue;
                var lower = path!.ToLowerInvariant();
                if (lower.Contains("tinyav")) continue;
                if (!RiskyDirs.Any(lower.Contains) || wl.IsPathExcluded(path) || WhitelistManager.IsKnownDevToolPath(path)) continue;
                if (p.StartTime < cutoff) continue;

                var (valid, signer) = SignatureVerifier.Verify(path);
                if (valid && wl.IsSignerTrusted(signer)) continue;

                if (Suspend(p.Id))
                    suspended.Add((p.Id, p.ProcessName, path));
            }
            catch { }
            finally { p.Dispose(); }
        }
        return suspended;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint desiredAccess, bool inheritHandle, int processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("ntdll.dll")]
    private static extern int NtSuspendProcess(IntPtr processHandle);

    [DllImport("ntdll.dll")]
    private static extern int NtResumeProcess(IntPtr processHandle);
}
