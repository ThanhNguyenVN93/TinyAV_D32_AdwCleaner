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

    public static bool IsStartupEnabled()
    {
        using var k = Registry.CurrentUser.OpenSubKey(RunKey);
        return k?.GetValue(RunVal) != null;
    }

    public static void SetStartup(string exePath, bool enable)
    {
        using var k = Registry.CurrentUser.CreateSubKey(RunKey, true);
        if (enable) k.SetValue(RunVal, $"\"{Path.GetFullPath(exePath)}\" --tray");
        else k.DeleteValue(RunVal, false);
    }
}
