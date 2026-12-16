using System.Diagnostics;
using System.Management;
using TinyAV.Core.Models;
using TinyAV.Core.Scanners;

namespace TinyAV.Core.Behavior;

/// <summary>
/// Giám sát hành vi tạo tiến trình theo thời gian thực (dùng Win32_ProcessStartTrace ETW khi có quyền Admin/SYSTEM,
/// fallback sang kiểm tra tiến trình mới định kỳ khi chạy user thường).
/// </summary>
public sealed class EtwBehaviorMonitor : IDisposable
{
    private static readonly string[] RiskyDirs = { @"\appdata\", @"\temp\", @"\users\public\", @"\programdata\", @"\downloads\" };
    private readonly WhitelistManager _wl;
    private ManagementEventWatcher? _wmiWatcher;
    private Timer? _pollTimer;
    private readonly HashSet<int> _seenPids = new();
    private bool _running;

    public bool UsingKernelTrace { get; private set; }
    public bool SuspendOnRiskyLaunch { get; set; }
    public Func<string, bool>? VerifyExecutableIsMalicious { get; set; }
    public event Action<Detection>? Detected;

    public EtwBehaviorMonitor(WhitelistManager wl) => _wl = wl;

    public void Start()
    {
        if (_running) return;
        _running = true;
        try
        {
            _wmiWatcher = new ManagementEventWatcher(new WqlEventQuery("SELECT ProcessID, ProcessName FROM Win32_ProcessStartTrace"));
            _wmiWatcher.EventArrived += (_, e) =>
            {
                try
                {
                    int pid = Convert.ToInt32(e.NewEvent["ProcessID"]);
                    InspectPid(pid);
                }
                catch { }
            };
            _wmiWatcher.Start();
            UsingKernelTrace = true;
            return;
        }
        catch
        {
            _wmiWatcher?.Dispose();
            _wmiWatcher = null;
            UsingKernelTrace = false;
        }

        // Fallback cho user thường: snapshot PID hiện tại rồi kiểm tra PID mới mỗi 2 giây
        foreach (var p in Process.GetProcesses()) { _seenPids.Add(p.Id); p.Dispose(); }
        _pollTimer = new Timer(_ => PollNewProcesses(), null, 2000, 2000);
    }

    private void PollNewProcesses()
    {
        if (!_running) return;
        try
        {
            foreach (var p in Process.GetProcesses())
            {
                try
                {
                    if (_seenPids.Add(p.Id)) InspectProcess(p);
                }
                catch { }
                finally { p.Dispose(); }
            }
        }
        catch { }
    }

    private void InspectPid(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            InspectProcess(p);
        }
        catch { }
    }

    private void InspectProcess(Process p)
    {
        string? exe = null;
        try { exe = p.MainModule?.FileName; } catch { return; }
        if (string.IsNullOrEmpty(exe) || _wl.IsPathExcluded(exe!) || WhitelistManager.IsKnownDevToolPath(exe!)) return;

        var exeLower = exe!.ToLowerInvariant();
        if (exeLower.Contains("tinyav")) return;

        string cmd = GetCommandLine(p.Id) ?? "";
        var det = AnalyzeCommandLine(exe!, cmd, _wl);

        bool shouldSuspendScan = SuspendOnRiskyLaunch && VerifyExecutableIsMalicious != null &&
                                 p.Id > 4 && p.Id != Process.GetCurrentProcess().Id &&
                                 (det != null || RiskyDirs.Any(exeLower.Contains)) &&
                                 File.Exists(exe);
        if (shouldSuspendScan)
        {
            bool suspended = ProcessContainment.Suspend(p.Id);
            bool killed = false;
            try
            {
                if (VerifyExecutableIsMalicious!(exe!))
                {
                    try { p.Kill(); killed = true; } catch { }
                    AppLog.Warn($"[ETW BLOCK] Đóng băng & chặn tiến trình độc hại pid={p.Id}: {exe}");
                    Detected?.Invoke(new Detection(DetectionKind.Process, Severity.Critical, "Behavior.BlockedMaliciousProcess", exe!, $"pid={p.Id} đã bị đóng băng và kết thúc trước khi chạy"));
                    return;
                }
            }
            catch (Exception ex)
            {
                AppLog.Warn($"ETW VerifyExecutable lỗi ({exe}): {ex.Message}");
            }
            finally
            {
                if (suspended && !killed) ProcessContainment.Resume(p.Id);
            }
        }

        if (det != null) Detected?.Invoke(det);
    }

    public static Detection? AnalyzeCommandLine(string exePath, string cmdLine, WhitelistManager wl)
    {
        var exeLower = exePath.ToLowerInvariant();
        var cmdLower = cmdLine.ToLowerInvariant();
        var file = Path.GetFileName(exeLower);

        if (file is "powershell.exe" or "pwsh.exe" &&
            (cmdLower.Contains(" -enc") || cmdLower.Contains(" -encodedcommand") || cmdLower.Contains("downloadstring(") || cmdLower.Contains("frombase64string(")))
            return new Detection(DetectionKind.Process, Severity.Critical, "Behavior.EncodedPowerShell", exePath, cmdLine);

        if (file == "mshta.exe" && (cmdLower.Contains("http://") || cmdLower.Contains("https://") || cmdLower.Contains("javascript:") || cmdLower.Contains("vbscript:")))
            return new Detection(DetectionKind.Process, Severity.Critical, "Behavior.MshtaRemote", exePath, cmdLine);

        if (file == "certutil.exe" && cmdLower.Contains("-urlcache"))
            return new Detection(DetectionKind.Process, Severity.Warning, "Behavior.CertutilDownload", exePath, cmdLine);

        if (file == "regsvr32.exe" && (cmdLower.Contains("/i:http") || cmdLower.Contains("scrobj.dll")))
            return new Detection(DetectionKind.Process, Severity.Critical, "Behavior.Regsvr32Squiblydoo", exePath, cmdLine);

        if (RiskyDirs.Any(exeLower.Contains) && File.Exists(exePath) && !wl.IsPathExcluded(exePath) && !WhitelistManager.IsKnownDevToolPath(exePath))
        {
            var (valid, _) = SignatureVerifier.Verify(exePath);
            if (!valid)
                return new Detection(DetectionKind.Process, Severity.Suspicious, "Behavior.UnsignedUserDirLaunch", exePath,
                    string.IsNullOrEmpty(cmdLine) ? "Tiến trình không ký vừa khởi chạy từ thư mục rủi ro" : cmdLine);
        }
        return null;
    }

    private static string? GetCommandLine(int pid)
    {
        try
        {
            using var s = new ManagementObjectSearcher($"SELECT CommandLine FROM Win32_Process WHERE ProcessId = {pid}");
            foreach (ManagementObject o in s.Get()) return o["CommandLine"]?.ToString();
        }
        catch { }
        return null;
    }

    public void Stop()
    {
        _running = false;
        UsingKernelTrace = false;
        try { _wmiWatcher?.Stop(); } catch { }
        _wmiWatcher?.Dispose();
        _wmiWatcher = null;
        _pollTimer?.Dispose();
        _pollTimer = null;
    }

    public void Dispose() => Stop();
}
