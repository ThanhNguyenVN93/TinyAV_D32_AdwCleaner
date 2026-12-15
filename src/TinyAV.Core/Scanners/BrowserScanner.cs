using System.Text.Json;
using Microsoft.Win32;
using TinyAV.Core.Models;

namespace TinyAV.Core.Scanners;

/// <summary>Chrome/Edge/Cốc Cốc/Brave: extension ID blacklist (thư mục + Registry sideload), đọc tên từ manifest.json, Preferences hijacker, policy ép buộc.</summary>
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
        ("Chrome", @"Google\Chrome\User Data"),
        ("Edge", @"Microsoft\Edge\User Data"),
        ("CocCoc", @"CocCoc\Browser\User Data"),
        ("Brave", @"BraveSoftware\Brave-Browser\User Data")
    };
    private static readonly string[] PolicyRoots = { @"SOFTWARE\Policies\Google\Chrome", @"SOFTWARE\Policies\Microsoft\Edge" };
    private static readonly string[] BadPolicies = { "ExtensionInstallForcelist", "HomepageLocation", "RestoreOnStartupURLs", "DefaultSearchProviderSearchURL", "ProxySettings" };
    private static readonly string[] SideloadRoots =
    {
        @"Software\Google\Chrome\Extensions",
        @"Software\WOW6432Node\Google\Chrome\Extensions",
        @"Software\Microsoft\Edge\Extensions",
        @"Software\WOW6432Node\Microsoft\Edge\Extensions"
    };

    public IEnumerable<Detection> Scan()
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        foreach (var (name, rel) in Browsers)
        {
            var root = Path.Combine(local, rel);
            foreach (var d in ScanUserDataDir(root, name)) yield return d;
        }
        foreach (var hive in new[] { (Registry.LocalMachine, "HKLM"), (Registry.CurrentUser, "HKCU") })
        {
            foreach (var pr in PolicyRoots)
            {
                using var k = hive.Item1.OpenSubKey(pr);
                if (k == null) continue;
                foreach (var v in k.GetValueNames().Concat(k.GetSubKeyNames()).Where(n => BadPolicies.Contains(n, StringComparer.OrdinalIgnoreCase)))
                    yield return new(DetectionKind.Browser, Severity.Suspicious, "Browser.ForcedPolicy", $@"{hive.Item2}\{pr}\{v}", "Policy trình duyệt bị ép (kiểm tra máy không thuộc Domain/MDM)");
            }
            foreach (var sr in SideloadRoots)
            {
                using var k = hive.Item1.OpenSubKey(sr);
                if (k == null) continue;
                foreach (var id in k.GetSubKeyNames())
                {
                    if (_extSet.Contains(id))
                        yield return new(DetectionKind.Browser, Severity.Warning, "PUP.BrowserExtension.Reg", $@"{hive.Item2}\{sr}\{id}", "Registry sideload extension nằm trong blacklist");
                }
            }
        }
    }

    public IEnumerable<Detection> ScanUserDataDir(string userDataRoot, string browserName)
    {
        if (!Directory.Exists(userDataRoot)) yield break;
        foreach (var profile in Directory.EnumerateDirectories(userDataRoot).Where(d => Path.GetFileName(d) is "Default" || Path.GetFileName(d).StartsWith("Profile ")))
        {
            var ext = Path.Combine(profile, "Extensions");
            if (Directory.Exists(ext))
            {
                foreach (var dir in Directory.EnumerateDirectories(ext))
                {
                    var id = Path.GetFileName(dir);
                    if (_extSet.Contains(id))
                    {
                        var extName = ReadExtensionName(dir);
                        var label = string.IsNullOrEmpty(extName) ? id : $"\"{extName}\" ({id})";
                        yield return new(DetectionKind.Browser, Severity.Warning, "PUP.BrowserExtension", dir, $"{browserName}: extension {label} nằm trong blacklist");
                    }
                }
            }
            var pref = Path.Combine(profile, "Preferences");
            var pd = CheckPreferencesFile(pref, $"{browserName} ({Path.GetFileName(profile)})");
            if (pd != null) yield return pd;
        }
    }

    public static string? ReadExtensionName(string extDir)
    {
        try
        {
            if (!Directory.Exists(extDir)) return null;
            foreach (var verDir in Directory.EnumerateDirectories(extDir).OrderByDescending(d => d))
            {
                var manifest = Path.Combine(verDir, "manifest.json");
                if (!File.Exists(manifest)) continue;
                using var doc = JsonDocument.Parse(File.ReadAllText(manifest));
                if (!doc.RootElement.TryGetProperty("name", out var n) || n.ValueKind != JsonValueKind.String) continue;
                var raw = n.GetString()?.Trim();
                if (string.IsNullOrEmpty(raw)) continue;
                if (raw!.StartsWith("__MSG_", StringComparison.Ordinal) && raw.EndsWith("__", StringComparison.Ordinal))
                {
                    var msgKey = raw.Substring(6, raw.Length - 8);
                    var resolved = ResolveLocaleMessage(verDir, msgKey);
                    if (!string.IsNullOrEmpty(resolved)) return resolved;
                }
                return raw;
            }
        }
        catch { }
        return null;
    }

    private static string? ResolveLocaleMessage(string verDir, string msgKey)
    {
        var localesDir = Path.Combine(verDir, "_locales");
        if (!Directory.Exists(localesDir)) return null;
        var candidates = new[] { Path.Combine(localesDir, "en", "messages.json"), Path.Combine(localesDir, "en_US", "messages.json") }
            .Concat(Directory.EnumerateDirectories(localesDir).Select(d => Path.Combine(d, "messages.json")));
        foreach (var f in candidates)
        {
            if (!File.Exists(f)) continue;
            try
            {
                using var doc = JsonDocument.Parse(File.ReadAllText(f));
                foreach (var prop in doc.RootElement.EnumerateObject())
                {
                    if (!prop.Name.Equals(msgKey, StringComparison.OrdinalIgnoreCase)) continue;
                    if (prop.Value.TryGetProperty("message", out var m) && m.ValueKind == JsonValueKind.String)
                        return m.GetString()?.Trim();
                }
            }
            catch { }
        }
        return null;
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
