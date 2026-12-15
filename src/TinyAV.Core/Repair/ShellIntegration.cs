using Microsoft.Win32;

namespace TinyAV.Core.Repair;

/// <summary>Tích hợp menu chuột phải Windows Explorer ("Quét bằng TinyAV") qua HKCU (không cần Admin).</summary>
public static class ShellIntegration
{
    private const string FileKey = @"Software\Classes\*\shell\TinyAVScan";
    private const string DirKey = @"Software\Classes\Directory\shell\TinyAVScan";

    public static bool IsInstalled()
    {
        using var k = Registry.CurrentUser.OpenSubKey(FileKey + @"\command");
        return k?.GetValue(null) != null;
    }

    public static void Install(string exePath)
    {
        var full = Path.GetFullPath(exePath);
        foreach (var root in new[] { FileKey, DirKey })
        {
            using var k = Registry.CurrentUser.CreateSubKey(root, true);
            k.SetValue(null, "Quét bằng TinyAV");
            k.SetValue("Icon", $"\"{full}\",0");
            using var cmd = Registry.CurrentUser.CreateSubKey(root + @"\command", true);
            cmd.SetValue(null, $"\"{full}\" \"%1\"");
        }
    }

    public static void Uninstall()
    {
        foreach (var root in new[] { FileKey, DirKey })
            Registry.CurrentUser.DeleteSubKeyTree(root, false);
    }

    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string RunVal = "TinyAV";
    private const string TaskName = "TinyAV_AutoStart";

    public static bool IsStartupEnabled()
    {
        try
        {
            using var k = Registry.CurrentUser.OpenSubKey(RunKey);
            if (k?.GetValue(RunVal) != null) return true;
        }
        catch { }
        return RunSchtasks($"/Query /TN \"{TaskName}\"") == 0;
    }

    /// <summary>Bật khởi động cùng Windows (ưu tiên HKCU Run, fallback sang Scheduled Task ONLOGON nếu Registry bị chặn).</summary>
    public static void SetStartup(string exePath, bool enable)
    {
        var cmd = $"\"{Path.GetFullPath(exePath)}\" --tray";
        if (!enable)
        {
            try { using var k = Registry.CurrentUser.OpenSubKey(RunKey, true); k?.DeleteValue(RunVal, false); } catch { }
            RunSchtasks($"/Delete /TN \"{TaskName}\" /F");
            return;
        }

        bool regOk = false;
        try
        {
            using var k = Registry.CurrentUser.CreateSubKey(RunKey, true);
            k.SetValue(RunVal, cmd);
            regOk = k.GetValue(RunVal)?.ToString() == cmd;
        }
        catch { }

        if (!regOk)
            RunSchtasks($"/Create /TN \"{TaskName}\" /TR \"{cmd.Replace("\"", "\\\"")}\" /SC ONLOGON /F");
    }

    private static int RunSchtasks(string args)
    {
        try
        {
            using var p = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("schtasks.exe", args)
            { CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true });
            p?.WaitForExit(10000);
            return p?.ExitCode ?? -1;
        }
        catch { return -1; }
    }
}
