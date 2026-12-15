using System.Text.Json;
using Microsoft.Win32;
using TinyAV.Core.Models;

namespace TinyAV.Core.Scanners;

/// <summary>Chrome/Edge/Cốc Cốc: extension ID blacklist, Preferences hijacker, policy ép buộc.</summary>
public sealed class BrowserScanner
{
    private readonly AdwIndicators _ind;
    private readonly HashSet<string> _extSet;
    public BrowserScanner(AdwIndicators ind)
    {
        _ind = ind;
        _extSet = new HashSet<string>(ind.BrowserExtensions, StringComparer.OrdinalIgnoreCase);
    }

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
                if (Directory.Exists(ext))
                {
                    foreach (var dir in Directory.EnumerateDirectories(ext))
                    {
                        var id = Path.GetFileName(dir);
                        if (_extSet.Contains(id))
                            yield return new(DetectionKind.Browser, Severity.Warning, "PUP.BrowserExtension", dir, $"{name}: extension ID {id} nằm trong blacklist");
                    }
                }
                var pref = Path.Combine(profile, "Preferences");
                var pd = CheckPreferencesFile(pref, $"{name} ({Path.GetFileName(profile)})");
                if (pd != null) yield return pd;
            }
        }
        foreach (var hive in new[] { (Registry.LocalMachine, "HKLM"), (Registry.CurrentUser, "HKCU") })
            foreach (var pr in PolicyRoots)
            {
                using var k = hive.Item1.OpenSubKey(pr);
                if (k == null) continue;
                foreach (var v in k.GetValueNames().Concat(k.GetSubKeyNames()).Where(n => BadPolicies.Contains(n, StringComparer.OrdinalIgnoreCase)))
                    yield return new(DetectionKind.Browser, Severity.Suspicious, "Browser.ForcedPolicy", $@"{hive.Item2}\{pr}\{v}", "Policy trình duyệt bị ép (kiểm tra máy không thuộc Domain/MDM)");
            }
    }

    public Detection? CheckPreferencesFile(string prefPath, string label)
    {
        try
        {
            var fi = new FileInfo(prefPath);
            if (!fi.Exists || fi.Length == 0 || fi.Length > 10 * 1024 * 1024) return null;
            using var doc = JsonDocument.Parse(File.ReadAllText(prefPath));
            var root = doc.RootElement;
            var hits = new List<string>();

            if (root.TryGetProperty("homepage", out var hp) && hp.ValueKind == JsonValueKind.String)
            {
                var u = hp.GetString() ?? "";
                if (MatchHijacker(u) is string dom) hits.Add($"homepage={dom}");
            }
            if (root.TryGetProperty("session", out var sess) && sess.ValueKind == JsonValueKind.Object
                && sess.TryGetProperty("startup_urls", out var urls) && urls.ValueKind == JsonValueKind.Array)
            {
                foreach (var item in urls.EnumerateArray())
                    if (item.ValueKind == JsonValueKind.String && MatchHijacker(item.GetString() ?? "") is string dom)
                        hits.Add($"startup={dom}");
            }
            if (root.TryGetProperty("default_search_provider_data", out var dsp) && dsp.ValueKind == JsonValueKind.Object
                && dsp.TryGetProperty("template_url_data", out var tud) && tud.ValueKind == JsonValueKind.Object
                && tud.TryGetProperty("url", out var su) && su.ValueKind == JsonValueKind.String)
            {
                if (MatchHijacker(su.GetString() ?? "") is string dom) hits.Add($"search={dom}");
            }

            if (hits.Count == 0) return null;
            return new Detection(DetectionKind.Browser, Severity.Warning, "Browser.HijackedPref", prefPath,
                $"{label}: {string.Join(", ", hits.Distinct(StringComparer.OrdinalIgnoreCase))}");
        }
        catch
        {
            return null;
        }
    }

    public string? MatchHijacker(string url)
    {
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return null;
        var host = uri.Host;
        foreach (var dom in _ind.HijackerDomains)
            if (host.Equals(dom, StringComparison.OrdinalIgnoreCase) || host.EndsWith("." + dom, StringComparison.OrdinalIgnoreCase))
                return dom;
        return null;
    }
}
