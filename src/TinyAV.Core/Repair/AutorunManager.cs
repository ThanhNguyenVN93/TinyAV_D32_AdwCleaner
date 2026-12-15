using System.Diagnostics;
using Microsoft.Win32;
using TinyAV.Core.Scanners;

namespace TinyAV.Core.Repair;

public sealed record AutorunEntry(
    string Kind,
    string Location,
    string Name,
    string Command,
    string? ExePath,
    bool Signed,
    string? Signer);

/// <summary>Autoruns mini: liệt kê & xóa (có backup) các mục Run/RunOnce, Startup folder và Service bên thứ 3.</summary>
public static class AutorunManager
{
    private static readonly string[] RunKeys =
    {
        @"Software\Microsoft\Windows\CurrentVersion\Run",
        @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
        @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"
    };

    public static List<AutorunEntry> ListAll()
    {
        var list = new List<AutorunEntry>();
        var sigCache = new Dictionary<string, (bool Valid, string? Signer)>(StringComparer.OrdinalIgnoreCase);

        (bool Valid, string? Signer) Verify(string? path)
        {
            if (string.IsNullOrEmpty(path) || !File.Exists(path)) return (false, null);
            if (!sigCache.TryGetValue(path!, out var v))
            {
                v = SignatureVerifier.Verify(path!);
                sigCache[path!] = v;
            }
            return v;
        }

        // 1. Registry Run / RunOnce
        foreach (var (hive, hiveName) in new[] { (Registry.CurrentUser, "HKCU"), (Registry.LocalMachine, "HKLM") })
        {
            foreach (var sub in RunKeys)
            {
                try
                {
                    using var k = hive.OpenSubKey(sub);
                    if (k == null) continue;
                    foreach (var valName in k.GetValueNames())
                    {
                        var cmd = k.GetValue(valName)?.ToString();
                        if (string.IsNullOrWhiteSpace(cmd)) continue;
                        var exe = PersistenceScanner.ExtractExePath(cmd!);
                        var (ok, signer) = Verify(exe);
                        list.Add(new AutorunEntry("Registry Run", $@"{hiveName}\{sub}", valName, cmd, exe, ok, signer));
                    }
                }
                catch { }
            }
        }

        // 2. Startup folders
        foreach (var dir in new[] { Environment.GetFolderPath(Environment.SpecialFolder.Startup), Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup) })
        {
            if (string.IsNullOrEmpty(dir) || !Directory.Exists(dir)) continue;
            try
            {
                foreach (var f in Directory.EnumerateFiles(dir))
                {
                    if (f.EndsWith("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                    string? target = f;
                    string cmd = f;
                    if (f.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) && LnkParser.Parse(f) is { } li)
                    {
                        target = li.Target;
                        cmd = $"{li.Target} {li.Arguments}".Trim();
                    }
                    var (ok, signer) = Verify(target);
                    list.Add(new AutorunEntry("Startup", dir, Path.GetFileName(f), cmd, File.Exists(target) ? target : f, ok, signer));
                }
            }
            catch { }
        }

        // 3. Third-party Services (Auto/Boot/System start, non-svchost)
        try
        {
            var winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows).TrimEnd('\\') + "\\";
            using var svcs = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            if (svcs != null)
            {
                foreach (var svcName in svcs.GetSubKeyNames())
                {
                    try
                    {
                        using var s = svcs.OpenSubKey(svcName);
                        if (s == null) continue;
                        int start = Convert.ToInt32(s.GetValue("Start") ?? 4);
                        if (start > 2) continue; // chỉ lấy Auto/System/Boot
                        var img = s.GetValue("ImagePath")?.ToString();
                        if (string.IsNullOrWhiteSpace(img)) continue;
                        var exe = PersistenceScanner.ExtractExePath(img!);
                        if (exe != null && exe.StartsWith(winDir, StringComparison.OrdinalIgnoreCase)) continue;
                        var (ok, signer) = Verify(exe);
                        list.Add(new AutorunEntry("Service", $@"HKLM\SYSTEM\CurrentControlSet\Services\{svcName}", svcName, img, exe, ok, signer));
                    }
                    catch { }
                }
            }
        }
        catch { }

        return list
            .OrderBy(e => e.Signed)
            .ThenBy(e => e.Kind, StringComparer.OrdinalIgnoreCase)
            .ThenBy(e => e.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public static RemediationResult DeleteEntry(AutorunEntry e, string backupDir)
    {
        Directory.CreateDirectory(backupDir);
        try
        {
            if (e.Kind == "Registry Run")
            {
                int cut = e.Location.IndexOf('\\');
                var hive = e.Location.Substring(0, cut);
                var sub = e.Location.Substring(cut + 1);
                var bk = new RegistryBackup(backupDir);
                bk.Record(hive, sub, e.Name);
                bk.Save("autorun_" + e.Name);
                using var k = RegistryBackup.HiveOf(hive).OpenSubKey(sub, true);
                if (k == null) return new(false, "Không mở được khóa Registry (cần Admin cho HKLM)");
                k.DeleteValue(e.Name, false);
                AppLog.Info($"AutorunManager: xóa Registry Run [{e.Location}\\{e.Name}] ({e.Command})");
                return new(true, $"Đã xóa mục khởi động '{e.Name}' (có backup)");
            }

            if (e.Kind == "Startup")
            {
                var full = Path.Combine(e.Location, e.Name);
                if (!File.Exists(full)) return new(false, "File Startup không còn tồn tại");
                var dest = Path.Combine(backupDir, $"startup_{DateTime.Now:yyyyMMdd_HHmmss}_{e.Name}");
                File.Move(full, dest);
                AppLog.Info($"AutorunManager: chuyển Startup '{full}' → '{dest}'");
                return new(true, $"Đã chuyển '{e.Name}' vào thư mục backup");
            }

            if (e.Kind == "Service")
            {
                var bk = new RegistryBackup(backupDir);
                var sub = e.Location.Substring("HKLM\\".Length);
                bk.Record("HKLM", sub, "ImagePath");
                bk.Record("HKLM", sub, "Start");
                bk.Save("svc_" + e.Name);

                using (var p1 = Process.Start(new ProcessStartInfo("sc.exe", $"stop \"{e.Name}\"") { CreateNoWindow = true, UseShellExecute = false }))
                    p1?.WaitForExit(10000);
                using var p2 = Process.Start(new ProcessStartInfo("sc.exe", $"delete \"{e.Name}\"") { CreateNoWindow = true, UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true });
                p2?.WaitForExit(10000);
                var ok = (p2?.ExitCode ?? -1) == 0;
                AppLog.Info($"AutorunManager: xóa Service '{e.Name}' -> ok={ok}");
                return ok
                    ? new(true, $"Đã dừng & xóa Service '{e.Name}' (có backup)")
                    : new(false, $"Không xóa được Service '{e.Name}' (cần quyền Admin)");
            }

            return new(false, "Loại mục không hỗ trợ");
        }
        catch (Exception ex) { return new(false, ex.Message); }
    }
}
