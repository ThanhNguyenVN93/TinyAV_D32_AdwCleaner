using System.Diagnostics;
using TinyAV.Core.Models;
using TinyAV.Core.Scanners;

namespace TinyAV.Core.Repair;

public sealed record RemediationResult(bool Success, string Message);

/// <summary>Xử lý các phát hiện không phải file thường: Run, Winlogon, WMI, Scheduled Task, Browser Policy/Extension. Luôn backup trước.</summary>
public sealed class Remediator
{
    private readonly string _backupDir;
    public Remediator(string backupDir) { _backupDir = backupDir; Directory.CreateDirectory(backupDir); }

    public static bool CanHandle(Detection d) =>
        (d.Kind == DetectionKind.Persistence &&
         (d.Name.StartsWith("Persistence.Run.") || d.Name == "PUP.BlockedSigner" || d.Name == "PUP.BlockedSigner.Service" || d.Name == "Persistence.Service.UnsignedUserDir" || d.Name.StartsWith("Persistence.Winlogon.") || d.Name.StartsWith("Persistence.WMI.") || d.Name == "Persistence.Task.UserDir" || d.Name.StartsWith("Persistence.IFEO.") || d.Name == "Persistence.AppInitDll" || d.Name == "Persistence.ShellExt.UnsignedUserDir" || d.Name == "PUP.KnownRegistry" || d.Name == "PUP.UninstallEntry"))
        || (d.Kind == DetectionKind.Browser && (d.Name == "Browser.ForcedPolicy" || d.Name == "PUP.BrowserExtension" || d.Name == "PUP.BrowserExtension.Reg" || d.Name == "Browser.SuspiciousSideloadExt" || d.Name == "Browser.RiskyThirdPartyExt" || d.Name == "Browser.HijackedPref" || d.Name == "Browser.FirefoxHijackedPref" || d.Name == "Browser.HijackedShortcut"))
        || d.Name == "Office.Macro.Suspicious"
        || d.Name == "ADS.HiddenPayload";

    public RemediationResult Fix(Detection d)
    {
        try
        {
            if (d.Name.StartsWith("Persistence.WMI."))
                return WmiScanner.Remove(d.Target) ? new(true, "Đã xóa WMI consumer + binding") : new(false, "Không xóa được WMI (cần Admin)");
            if (d.Name.StartsWith("Persistence.Winlogon."))
            {
                var r = new SystemRepair(_backupDir).FixWinlogon();
                return new(r.Success, r.Success ? "Đã đặt lại Winlogon" : r.Message);
            }
            if (d.Name == "Persistence.Task.UserDir")
                return FixScheduledTask(d.Target);
            if (d.Name == "Persistence.Service.UnsignedUserDir" || d.Name == "PUP.BlockedSigner.Service")
                return FixService(d.Target);
            if (d.Name == "Persistence.ShellExt.UnsignedUserDir")
                return FixBrowserPolicy(d.Target);
            if (d.Name == "Browser.ForcedPolicy" || d.Name == "PUP.BrowserExtension.Reg" || d.Name == "Browser.SuspiciousSideloadExt")
                return FixBrowserPolicy(d.Target);
            if (d.Name == "PUP.BrowserExtension" || d.Name == "Browser.RiskyThirdPartyExt")
                return FixBrowserExtension(d.Target);
            if (d.Name == "Browser.HijackedPref")
                return FixBrowserPreferences(d.Target);
            if (d.Name == "Browser.FirefoxHijackedPref")
                return FixFirefoxPrefs(d.Target);
            if (d.Name == "Browser.HijackedShortcut")
                return FixHijackedShortcut(d.Target);
            if (d.Name == "PUP.UninstallEntry")
                return FixPupUninstall(d.Target);
            if (d.Name == "Office.Macro.Suspicious")
            {
                var (ok, msg) = OfficeMacroScanner.SanitizeOpenXml(d.Target, _backupDir);
                return new(ok, msg);
            }
            if (d.Name == "ADS.HiddenPayload")
                return AdsScanner.DeleteStream(d.Target) ? new(true, "Đã xóa luồng ẩn NTFS ADS") : new(false, "Không xóa được luồng ADS");
            if (d.Name == "PUP.KnownRegistry")
                return new(false, "Khóa registry PUP: kiểm tra thủ công (tab Cứu hộ → Browser Policies nếu là policy)");

            // Run key: Target = HIVE\Subkey\ValueName
            var (hive, key, val) = SplitRegistryTarget(d.Target);
            if (hive == null) return new(false, "Target không hợp lệ");
            var bk = new RegistryBackup(_backupDir); bk.Record(hive, key, val); bk.Save("run_" + SafeName(val));
            using var k = RegistryBackup.HiveOf(hive).OpenSubKey(key, true);
            if (k == null) return new(false, "Không mở được khóa (cần Admin cho HKLM)");
            k.DeleteValue(val, false);
            return new(true, $"Đã xóa giá trị Run '{val}' (có backup)");
        }
        catch (Exception e) { return new(false, e.Message); }
    }

    private RemediationResult FixScheduledTask(string taskFilePath)
    {
        var tasksRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "Tasks");
        var full = Path.GetFullPath(taskFilePath);
        if (File.Exists(full))
            File.Copy(full, Path.Combine(_backupDir, $"task_{DateTime.Now:yyyyMMdd_HHmmss}_{SafeName(Path.GetFileName(full))}.xml"), true);

        string taskName = full.StartsWith(tasksRoot, StringComparison.OrdinalIgnoreCase)
            ? "\\" + full.Substring(tasksRoot.Length).TrimStart('\\')
            : "\\" + Path.GetFileName(full);

        using var p = Process.Start(new ProcessStartInfo("schtasks.exe", $"/Delete /TN \"{taskName}\" /F")
        {
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardError = true,
            RedirectStandardOutput = true
        });
        p?.WaitForExit(10000);
        if (p?.ExitCode == 0)
            return new(true, $"Đã xóa Scheduled Task '{taskName}' (có backup XML)");

        var err = p?.StandardError.ReadToEnd().Trim() ?? "";
        return new(false, err.Length == 0 ? "Không xóa được Scheduled Task (cần Admin)" : err);
    }

    private RemediationResult FixBrowserPolicy(string target)
    {
        var (hive, key, name) = SplitRegistryTarget(target);
        if (hive == null) return new(false, "Policy target không hợp lệ");
        using var k = RegistryBackup.HiveOf(hive).OpenSubKey(key, true);
        if (k == null) return new(false, "Không mở được khóa policy (cần Admin cho HKLM)");

        if (k.GetValueNames().Contains(name, StringComparer.OrdinalIgnoreCase))
        {
            var bk = new RegistryBackup(_backupDir); bk.Record(hive, key, name); bk.Save("policy_" + SafeName(name));
            k.DeleteValue(name, false);
            return new(true, $"Đã gỡ Browser Policy '{name}' (có backup)");
        }
        if (k.GetSubKeyNames().Contains(name, StringComparer.OrdinalIgnoreCase))
        {
            using var sub = k.OpenSubKey(name);
            if (sub != null)
            {
                var bk = new RegistryBackup(_backupDir);
                foreach (var vn in sub.GetValueNames()) bk.Record(hive, key + "\\" + name, vn);
                bk.Save("policy_" + SafeName(name));
            }
            k.DeleteSubKeyTree(name, false);
            return new(true, $"Đã gỡ nhóm Browser Policy '{name}' (có backup)");
        }
        return new(false, "Không tìm thấy policy để gỡ");
    }

    private RemediationResult FixService(string target)
    {
        const string prefix = @"HKLM\SYSTEM\CurrentControlSet\Services\";
        if (!target.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
            return new(false, "Service target không hợp lệ");
        var svcName = target.Substring(prefix.Length);
        var keyPath = @"SYSTEM\CurrentControlSet\Services\" + svcName;
        var bk = new RegistryBackup(_backupDir); bk.Record("HKLM", keyPath, "Start"); bk.Save("svc_" + SafeName(svcName));
        using var k = RegistryBackup.HiveOf("HKLM").OpenSubKey(keyPath, true);
        if (k == null) return new(false, "Không mở được khóa service (cần Admin)");
        using (var p = Process.Start(new ProcessStartInfo("sc.exe", $"stop \"{svcName}\"") { CreateNoWindow = true, UseShellExecute = false })) p?.WaitForExit(5000);
        k.SetValue("Start", 4, Microsoft.Win32.RegistryValueKind.DWord); // Disabled
        return new(true, $"Đã dừng & vô hiệu hóa service '{svcName}' (có backup)");
    }

    private RemediationResult FixBrowserPreferences(string prefPath)
    {
        if (!File.Exists(prefPath)) return new(false, "Không tìm thấy file Preferences");
        File.Copy(prefPath, Path.Combine(_backupDir, $"prefs_{DateTime.Now:yyyyMMdd_HHmmss}_Preferences.json"), true);
        var node = System.Text.Json.Nodes.JsonNode.Parse(File.ReadAllText(prefPath))?.AsObject();
        if (node == null) return new(false, "Preferences không phải JSON hợp lệ");

        var scanner = new BrowserScanner(AdwIndicators.Load(null));
        if (node["homepage"] is System.Text.Json.Nodes.JsonValue hv && hv.TryGetValue<string>(out var hp) && scanner.MatchHijacker(hp) != null)
        {
            node.Remove("homepage");
            node["homepage_is_newtabpage"] = true;
        }
        if (node["session"]?["startup_urls"] is System.Text.Json.Nodes.JsonArray arr)
        {
            for (int i = arr.Count - 1; i >= 0; i--)
                if (arr[i] is System.Text.Json.Nodes.JsonValue sv && sv.TryGetValue<string>(out var su) && scanner.MatchHijacker(su) != null)
                    arr.RemoveAt(i);
        }
        if (node["default_search_provider_data"]?["template_url_data"]?["url"] is System.Text.Json.Nodes.JsonValue dv
            && dv.TryGetValue<string>(out var durl) && scanner.MatchHijacker(durl) != null)
        {
            node.Remove("default_search_provider_data");
        }
        File.WriteAllText(prefPath, node.ToJsonString());
        return new(true, "Đã dọn hijacker khỏi Preferences (có backup)");
    }

    private RemediationResult FixFirefoxPrefs(string prefsJsPath)
    {
        if (!File.Exists(prefsJsPath)) return new(false, "Không tìm thấy prefs.js");
        File.Copy(prefsJsPath, Path.Combine(_backupDir, $"ffprefs_{DateTime.Now:yyyyMMdd_HHmmss}_prefs.js"), true);
        var scanner = new BrowserScanner(AdwIndicators.Load(null));
        var kept = File.ReadAllLines(prefsJsPath).Where(line =>
        {
            var m = System.Text.RegularExpressions.Regex.Match(line, "user_pref\\(\"([^\"]+)\",\\s*\"([^\"]+)\"\\)");
            if (!m.Success) return true;
            var k = m.Groups[1].Value;
            return !((k == "browser.startup.homepage" || k == "browser.newtab.url") && scanner.MatchHijacker(m.Groups[2].Value) != null);
        }).ToArray();
        File.WriteAllLines(prefsJsPath, kept);
        return new(true, "Đã dọn hijacker khỏi Firefox prefs.js (có backup)");
    }

    private RemediationResult FixPupUninstall(string regTarget)
    {
        var (hive, parentKey, subName) = SplitRegistryTarget(regTarget);
        if (hive == null) return new(false, "Target không hợp lệ");
        var fullSub = parentKey + "\\" + subName;
        using var parent = RegistryBackup.HiveOf(hive).OpenSubKey(parentKey, true);
        if (parent == null) return new(false, "Không mở được nhánh Uninstall (cần Admin cho HKLM)");
        using (var sub = parent.OpenSubKey(subName, false))
        {
            if (sub == null) return new(false, "Mục Uninstall không còn tồn tại");
            var bk = new RegistryBackup(_backupDir);
            foreach (var v in sub.GetValueNames()) bk.Record(hive, fullSub, v);
            bk.Save("uninstall_" + SafeName(subName));
        }
        parent.DeleteSubKeyTree(subName, false);
        return new(true, $"Đã xóa mục Uninstall PUP '{subName}' (có backup)");
    }

    private RemediationResult FixHijackedShortcut(string lnkPath)
    {
        if (!File.Exists(lnkPath)) return new(false, "Shortcut không còn tồn tại");
        File.Copy(lnkPath, Path.Combine(_backupDir, $"lnk_{DateTime.Now:yyyyMMdd_HHmmss}_{SafeName(Path.GetFileName(lnkPath))}"), true);
        var shellType = Type.GetTypeFromProgID("WScript.Shell");
        if (shellType == null) return new(false, "Không khởi tạo được WScript.Shell");
        var shell = Activator.CreateInstance(shellType);
        try
        {
            var sc = shellType.InvokeMember("CreateShortcut", System.Reflection.BindingFlags.InvokeMethod, null, shell, new object[] { lnkPath });
            if (sc == null) return new(false, "Không đọc được shortcut .lnk");
            try
            {
                var scType = sc.GetType();
                scType.InvokeMember("Arguments", System.Reflection.BindingFlags.SetProperty, null, sc, new object[] { "" });
                scType.InvokeMember("Save", System.Reflection.BindingFlags.InvokeMethod, null, sc, null);
            }
            finally { System.Runtime.InteropServices.Marshal.FinalReleaseComObject(sc); }
        }
        finally { if (shell != null) System.Runtime.InteropServices.Marshal.FinalReleaseComObject(shell); }
        return new(true, "Đã xóa tham số độc hại khỏi shortcut .lnk (có backup)");
    }

    private RemediationResult FixBrowserExtension(string extDir)
    {
        if (!Directory.Exists(extDir)) return new(false, "Thư mục extension không còn tồn tại");
        var dest = Path.Combine(_backupDir, $"ext_{DateTime.Now:yyyyMMdd_HHmmss}_{SafeName(Path.GetFileName(extDir))}");
        Directory.Move(extDir, dest);
        return new(true, $"Đã gỡ & sao lưu extension tại {Path.GetFileName(dest)}");
    }

    private static (string? Hive, string Key, string Name) SplitRegistryTarget(string target)
    {
        var parts = target.Split(new[] { '\\' }, 2);
        if (parts.Length != 2) return (null, "", "");
        int cut = parts[1].LastIndexOf('\\');
        if (cut <= 0) return (null, "", "");
        return (parts[0], parts[1].Substring(0, cut), parts[1].Substring(cut + 1));
    }

    private static string SafeName(string s)
    {
        foreach (var c in Path.GetInvalidFileNameChars()) s = s.Replace(c, '_');
        return s.Length > 40 ? s.Substring(0, 40) : s;
    }
}
