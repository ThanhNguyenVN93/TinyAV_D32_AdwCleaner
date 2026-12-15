using System.Text.Json;
using Microsoft.Win32;
using TinyAV.Core.Models;

namespace TinyAV.Core.Scanners;

/// <summary>Chrome/Edge/Cốc Cốc: extension ID blacklist, policy ép buộc, sideload.</summary>
public sealed class BrowserScanner
{
    private readonly AdwIndicators _ind;
    public BrowserScanner(AdwIndicators ind) => _ind = ind;

    private static readonly (string Name, string Rel)[] Browsers =
    {
        ("Chrome", @"Google\Chrome\User Data"), ("Edge", @"Microsoft\Edge\User Data"), ("CocCoc", @"CocCoc\Browser\User Data")
    };
    private static readonly string[] PolicyRoots = { @"SOFTWARE\Policies\Google\Chrome", @"SOFTWARE\Policies\Microsoft\Edge" };
    private static readonly string[] BadPolicies = { "ExtensionInstallForcelist", "HomepageLocation", "RestoreOnStartupURLs", "DefaultSearchProviderSearchURL", "ProxySettings" };

    public IEnumerable<Detection> Scan()
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        foreach (var (name, rel) in Browsers)
        {
            var root = Path.Combine(local, rel);
            if (!Directory.Exists(root)) continue;
            foreach (var profile in Directory.EnumerateDirectories(root).Where(d => Path.GetFileName(d) is "Default" || Path.GetFileName(d).StartsWith("Profile ")))
            {
                var ext = Path.Combine(profile, "Extensions");
                if (!Directory.Exists(ext)) continue;
                foreach (var dir in Directory.EnumerateDirectories(ext))
                {
                    var id = Path.GetFileName(dir);
                    if (_ind.BrowserExtensions.Contains(id, StringComparer.OrdinalIgnoreCase))
                        yield return new(DetectionKind.Browser, Severity.Warning, "PUP.BrowserExtension", dir, $"{name}: extension ID {id} nằm trong blacklist");
                }
            }
        }
        if (false) yield break;
        foreach (var hive in new[] { (Registry.LocalMachine, "HKLM"), (Registry.CurrentUser, "HKCU") })
            foreach (var pr in PolicyRoots)
            {
                using var k = hive.Item1.OpenSubKey(pr);
                if (k == null) continue;
                foreach (var v in k.GetValueNames().Concat(k.GetSubKeyNames()).Where(n => BadPolicies.Contains(n, StringComparer.OrdinalIgnoreCase)))
                    yield return new(DetectionKind.Browser, Severity.Suspicious, "Browser.ForcedPolicy", $@"{hive.Item2}\{pr}\{v}", "Policy trình duyệt bị ép (kiểm tra máy không thuộc Domain/MDM)");
            }
    }
}
