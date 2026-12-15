using Microsoft.Win32;
using TinyAV.Core.Models;

namespace TinyAV.Core.Scanners;

/// <summary>Engine 4 (AdwCleaner): Run/RunOnce, Winlogon, Startup folders, Scheduled Tasks, indicators paths.</summary>
public sealed class PersistenceScanner
{
    private readonly AdwIndicators _ind;
    private readonly WhitelistManager _wl;
    public PersistenceScanner(AdwIndicators ind, WhitelistManager wl) { _ind = ind; _wl = wl; }

    private static readonly string[] RunKeys =
    {
        @"Software\Microsoft\Windows\CurrentVersion\Run", @"Software\Microsoft\Windows\CurrentVersion\RunOnce",
        @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce"
    };
    private static readonly string[] RiskyMarkers = { @"\appdata\", @"\temp\", @"\users\public\", @"\programdata\" };

    public static string? ExtractExePath(string command)
    {
        command = Environment.ExpandEnvironmentVariables(command.Trim());
        if (command.StartsWith("\"")) { int e = command.IndexOf('"', 1); return e > 1 ? command[1..e] : null; }
        int i = command.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        return i > 0 ? command[..(i + 4)] : null;
    }

    public IEnumerable<Detection> Scan()
    {
        if (false) yield break;
        foreach (var (hive, hiveName) in new[] { (Registry.CurrentUser, "HKCU"), (Registry.LocalMachine, "HKLM") })
            foreach (var sub in RunKeys)
            {
                using var key = hive.OpenSubKey(sub);
                if (key == null) continue;
                foreach (var name in key.GetValueNames())
                {
                    var cmd = key.GetValue(name)?.ToString();
                    if (string.IsNullOrWhiteSpace(cmd)) continue;
                    var d = CheckCommand(cmd, $@"{hiveName}\{sub}\{name}");
                    if (d != null) yield return d;
                }
            }

        using (var wl = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"))
        {
            var shell = wl?.GetValue("Shell")?.ToString();
            var userinit = wl?.GetValue("Userinit")?.ToString();
            if (shell != null && !shell.Trim().Equals("explorer.exe", StringComparison.OrdinalIgnoreCase))
                yield return new(DetectionKind.Persistence, Severity.Critical, "Persistence.Winlogon.Shell", @"HKLM\...\Winlogon\Shell", shell);
            if (userinit != null && !userinit.Trim().Equals(@"C:\Windows\system32\userinit.exe,", StringComparison.OrdinalIgnoreCase))
                yield return new(DetectionKind.Persistence, Severity.Critical, "Persistence.Winlogon.Userinit", @"HKLM\...\Winlogon\Userinit", userinit);
        }

        foreach (var dir in new[] { Environment.GetFolderPath(Environment.SpecialFolder.Startup), Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup) })
        {
            if (!Directory.Exists(dir)) continue;
            foreach (var f in Directory.EnumerateFiles(dir))
            {
                if (f.EndsWith("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                var ext = Path.GetExtension(f).ToLowerInvariant();
                if (ext is ".vbs" or ".js" or ".bat" or ".cmd" or ".ps1" or ".scr")
                    yield return new(DetectionKind.Persistence, Severity.Warning, "Persistence.Startup.Script", f);
                else if (ext == ".lnk" && LnkParser.Parse(f) is { } li && LnkParser.IsMalicious(li, out var why))
                    yield return new(DetectionKind.Persistence, Severity.Critical, "Persistence.Startup.MaliciousLnk", f, why);
            }
        }

        foreach (var d in ScanTasks()) yield return d;
        foreach (var d in ScanServices()) yield return d;

        foreach (var p in _ind.Paths)
        {
            var full = Environment.ExpandEnvironmentVariables(p);
            if (!_wl.IsPathExcluded(full) && (Directory.Exists(full) || File.Exists(full)))
                yield return new(DetectionKind.Persistence, Severity.Warning, "PUP.KnownPath", full);
        }
        foreach (var rk in _ind.RegistryKeys)
        {
            var (hive, sub) = SplitKey(rk);
            if (hive == null) continue;
            using var k = hive.OpenSubKey(sub);
            if (k != null) yield return new(DetectionKind.Persistence, Severity.Warning, "PUP.KnownRegistry", rk);
        }
    }

    private IEnumerable<Detection> ScanTasks()
    {
        var root = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "Tasks");
        if (!Directory.Exists(root)) yield break;
        IEnumerable<string> files;
        try { files = Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories).ToList(); } catch { yield break; }
        foreach (var f in files)
        {
            string xml;
            try { xml = File.ReadAllText(f); } catch { continue; }
            var m = System.Text.RegularExpressions.Regex.Match(xml, @"<Command>(.*?)</Command>", System.Text.RegularExpressions.RegexOptions.Singleline);
            if (!m.Success) continue;
            var cmd = Environment.ExpandEnvironmentVariables(System.Net.WebUtility.HtmlDecode(m.Groups[1].Value.Trim().Trim('"')));
            if (RiskyMarkers.Any(cmd.ToLowerInvariant().Contains) && !_wl.IsPathExcluded(cmd))
            {
                var (valid, signer) = File.Exists(cmd) ? SignatureVerifier.Verify(cmd) : (false, null);
                if (!(valid && _wl.IsSignerTrusted(signer)))
                    yield return new(DetectionKind.Persistence, Severity.Suspicious, "Persistence.Task.UserDir", f, cmd);
            }
        }
    }

    private IEnumerable<Detection> ScanServices()
    {
        const string root = @"SYSTEM\CurrentControlSet\Services";
        using var svcs = Registry.LocalMachine.OpenSubKey(root);
        if (svcs == null) yield break;
        foreach (var name in svcs.GetSubKeyNames())
        {
            using var k = svcs.OpenSubKey(name);
            if (k == null) continue;
            var start = k.GetValue("Start") is int s ? s : -1;
            var type = k.GetValue("Type") is int t ? t : -1;
            // Chỉ quét user-mode service (Own/Share/Interactive) đang bật (Auto=2, Manual=3)
            if (start is not (2 or 3) || (type & 0x30) == 0) continue;
            var img = k.GetValue("ImagePath")?.ToString();
            if (string.IsNullOrWhiteSpace(img)) continue;
            var exe = ExtractExePath(img!);
            if (exe == null || _wl.IsPathExcluded(exe) || WhitelistManager.IsKnownDevToolPath(exe) || !File.Exists(exe)) continue;
            var (valid, signer) = SignatureVerifier.Verify(exe);
            if (valid && _ind.BlockedSigners.Any(b => signer?.Contains(b, StringComparison.OrdinalIgnoreCase) == true))
                yield return new(DetectionKind.Persistence, Severity.Warning, "PUP.BlockedSigner.Service", $@"HKLM\{root}\{name}", $"{img} (signer={signer})");
            else if (!valid && RiskyMarkers.Any(exe.ToLowerInvariant().Contains))
                yield return new(DetectionKind.Persistence, Severity.Suspicious, "Persistence.Service.UnsignedUserDir", $@"HKLM\{root}\{name}", img);
        }
    }

    private Detection? CheckCommand(string cmd, string where)
    {
        var exe = ExtractExePath(cmd);
        var lower = cmd.ToLowerInvariant();
        if (lower.Contains("powershell") && (lower.Contains("-enc") || lower.Contains("hidden")))
            return new(DetectionKind.Persistence, Severity.Critical, "Persistence.Run.EncodedPowerShell", where, cmd);
        if (exe == null || _wl.IsPathExcluded(exe)) return null;
        if (!File.Exists(exe)) return null;
        var (valid, signer) = SignatureVerifier.Verify(exe);
        if (valid && (_wl.IsSignerTrusted(signer) || _ind.BlockedSigners.All(b => signer?.Contains(b, StringComparison.OrdinalIgnoreCase) != true))) return null;
        if (valid) return new(DetectionKind.Persistence, Severity.Warning, "PUP.BlockedSigner", where, $"{cmd} (signer={signer})");
        if (RiskyMarkers.Any(exe.ToLowerInvariant().Contains))
            return new(DetectionKind.Persistence, Severity.Suspicious, "Persistence.Run.UnsignedUserDir", where, cmd);
        return null;
    }

    public static (RegistryKey? Hive, string Sub) SplitKey(string full)
    {
        int i = full.IndexOf('\\');
        if (i < 0) return (null, "");
        var root = full[..i].ToUpperInvariant();
        RegistryKey? hive = root switch { "HKCU" or "HKEY_CURRENT_USER" => Registry.CurrentUser, "HKLM" or "HKEY_LOCAL_MACHINE" => Registry.LocalMachine, _ => null };
        return (hive, full[(i + 1)..]);
    }
}
