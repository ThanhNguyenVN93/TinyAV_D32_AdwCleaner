using System.Diagnostics;
using Microsoft.Win32;

namespace TinyAV.Core.Repair;

public sealed record RepairResult(string Action, bool Success, string Message);

/// <summary>Bộ cứu hộ D32/AdwCleaner. Mọi thay đổi Registry đều được backup JSON trước.</summary>
public sealed class SystemRepair
{
    private readonly RegistryBackup _bk;
    private readonly string _backupDir;
    public SystemRepair(string backupDir) { _backupDir = backupDir; _bk = new RegistryBackup(backupDir); }

    private const string PolSys = @"Software\Microsoft\Windows\CurrentVersion\Policies\System";
    private const string PolExp = @"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer";
    private const string ExpAdv = @"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced";
    private const string InetSet = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    private const string Winlogon = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";

    private void SetDword(string hive, string key, string name, int val)
    {
        _bk.Record(hive, key, name);
        using var k = RegistryBackup.HiveOf(hive).CreateSubKey(key, true);
        k.SetValue(name, val, RegistryValueKind.DWord);
    }

    private void DeleteValue(string hive, string key, string name)
    {
        _bk.Record(hive, key, name);
        using var k = RegistryBackup.HiveOf(hive).OpenSubKey(key, true);
        k?.DeleteValue(name, false);
    }

    private RepairResult Run(string action, Action a)
    {
        try { a(); return new(action, true, "OK"); }
        catch (Exception e) { return new(action, false, e.Message); }
    }

    public RepairResult UnlockTools() => Run("Mở khóa TaskMgr/Regedit/CMD", () =>
    {
        foreach (var h in new[] { "HKCU", "HKLM" })
            foreach (var v in new[] { "DisableTaskMgr", "DisableRegistryTools", "DisableCMD" })
            {
                try { DeleteValue(h, PolSys, v); } catch (UnauthorizedAccessException) when (h == "HKLM") { }
            }
        _bk.Save("unlock_tools");
    });

    public RepairResult RestoreFolderOptions() => Run("Folder Options & hiện đuôi file", () =>
    {
        DeleteValue("HKCU", PolExp, "NoFolderOptions");
        SetDword("HKCU", ExpAdv, "HideFileExt", 0);
        _bk.Save("folder_options");
    });

    public RepairResult FixWinlogon() => Run("Sửa Winlogon", () =>
    {
        _bk.Record("HKLM", Winlogon, "Shell"); _bk.Record("HKLM", Winlogon, "Userinit");
        using var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(Winlogon, true) ?? throw new InvalidOperationException("Không mở được Winlogon (cần Admin)");
        k.SetValue("Shell", "explorer.exe");
        k.SetValue("Userinit", @"C:\Windows\system32\userinit.exe,");
        _bk.Save("winlogon");
    });

    public const string DefaultHosts = "# Copyright (c) 1993-2009 Microsoft Corp.\r\n#\r\n# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.\r\n#\r\n# localhost name resolution is handled within DNS itself.\r\n#\t127.0.0.1       localhost\r\n#\t::1             localhost\r\n";

    public RepairResult ResetHosts(string? hostsPath = null) => Run("Reset hosts", () =>
    {
        hostsPath ??= Path.Combine(Environment.SystemDirectory, "drivers", "etc", "hosts");
        if (File.Exists(hostsPath)) File.Copy(hostsPath, Path.Combine(_backupDir, $"hosts_{DateTime.Now:yyyyMMdd_HHmmss}.bak"), true);
        if (File.Exists(hostsPath)) File.SetAttributes(hostsPath, FileAttributes.Normal);
        File.WriteAllText(hostsPath, DefaultHosts);
    });

    public RepairResult ResetProxy(bool runNetsh = true) => Run("Reset Proxy & Winsock", () =>
    {
        SetDword("HKCU", InetSet, "ProxyEnable", 0);
        DeleteValue("HKCU", InetSet, "ProxyServer");
        _bk.Save("proxy");
        if (!runNetsh) return;
        foreach (var (exe, args) in new[] { ("netsh", "winsock reset"), ("ipconfig", "/flushdns") })
            using (var p = Process.Start(new ProcessStartInfo(exe, args) { CreateNoWindow = true, UseShellExecute = false })) p?.WaitForExit(15000);
    });

    public RepairResult RemoveBrowserPolicies() => Run("Gỡ Browser Policies", () =>
    {
        foreach (var h in new[] { "HKLM", "HKCU" })
            foreach (var k in new[] { @"SOFTWARE\Policies\Google\Chrome", @"SOFTWARE\Policies\Microsoft\Edge" })
            {
                using var key = RegistryBackup.HiveOf(h).OpenSubKey(k, true);
                if (key == null) continue;
                foreach (var v in key.GetValueNames()) { _bk.Record(h, k, v); key.DeleteValue(v, false); }
            }
        _bk.Save("browser_policies");
    });

    public RepairResult CreateRestorePoint(string description = "TinyAV System Repair") => Run("Tạo Restore Point", () =>
    {
        var scope = new System.Management.ManagementScope(@"\\.\root\default");
        using var cls = new System.Management.ManagementClass(scope, new System.Management.ManagementPath("SystemRestore"), null);
        using var inParams = cls.GetMethodParameters("CreateRestorePoint");
        inParams["Description"] = description;
        inParams["RestorePointType"] = 0; // APPLICATION_INSTALL
        inParams["EventType"] = 100;      // BEGIN_SYSTEM_CHANGE
        using var outParams = cls.InvokeMethod("CreateRestorePoint", inParams, null);
        uint ret = Convert.ToUInt32(outParams["ReturnValue"]);
        if (ret != 0) throw new InvalidOperationException($"CreateRestorePoint trả về mã lỗi {ret} (kiểm tra System Protection đang bật và chạy quyền Admin).");
    });
}
