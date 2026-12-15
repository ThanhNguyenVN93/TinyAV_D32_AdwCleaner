using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using TinyAV.Core.Models;

namespace TinyAV.Core.Scanners;

/// <summary>Chrome/Edge/Cốc Cốc/Brave + Firefox: extension blacklist, sideload ngoài Store, Preferences/Secure Preferences hijacker, policy ép buộc.</summary>
public sealed class BrowserScanner
{
    private readonly AdwIndicators _ind;
    private readonly Network.NetworkGuard? _net;
    private readonly HashSet<string> _extSet;
    public BrowserScanner(AdwIndicators ind, Network.NetworkGuard? net = null)
    {
        _ind = ind;
        _net = net;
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
    private static readonly string[] RiskyDirs = { @"\appdata\", @"\temp\", @"\programdata\", @"\users\public\" };
    private static readonly string[] DangerousPerms = { "debugger", "proxy", "nativeMessaging", "webRequestBlocking" };
    private static readonly Regex FirefoxPrefRegex = new("user_pref\\(\"([^\"]+)\",\\s*\"([^\"]+)\"\\)", RegexOptions.Compiled);

    public IEnumerable<Detection> Scan()
    {
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        foreach (var (name, rel) in Browsers)
        {
            var root = Path.Combine(local, rel);
            foreach (var d in ScanUserDataDir(root, name)) yield return d;
        }

        var ffRoot = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), @"Mozilla\Firefox\Profiles");
        foreach (var d in ScanFirefoxProfiles(ffRoot)) yield return d;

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
                    var target = $@"{hive.Item2}\{sr}\{id}";
                    if (_extSet.Contains(id))
                    {
                        yield return new(DetectionKind.Browser, Severity.Warning, "PUP.BrowserExtension.Reg", target, "Registry sideload extension nằm trong blacklist");
                        continue;
                    }
                    using var sub = SafeOpen(k, id);
                    if (sub == null) continue;
                    var updateUrl = sub.GetValue("update_url")?.ToString() ?? "";
                    var extPath = sub.GetValue("path")?.ToString() ?? "";
                    if ((!string.IsNullOrEmpty(updateUrl) && !IsOfficialStoreUrl(updateUrl))
                        || RiskyDirs.Any(extPath.ToLowerInvariant().Contains))
                    {
                        yield return new(DetectionKind.Browser, Severity.Suspicious, "Browser.SuspiciousSideloadExt", target,
                            $"Sideload ngoài Store: {(string.IsNullOrEmpty(extPath) ? updateUrl : extPath)}");
                    }
                }
            }
        }
    }

    private static RegistryKey? SafeOpen(RegistryKey root, string subKey)
    {
        try { return root.OpenSubKey(subKey); }
        catch { return null; }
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
                    else if (CheckRiskyThirdPartyManifest(dir, out var detail))
                    {
                        yield return new(DetectionKind.Browser, Severity.Suspicious, "Browser.RiskyThirdPartyExt", dir, $"{browserName}: {detail}");
                    }
                }
            }
            var profName = Path.GetFileName(profile);
            foreach (var pf in new[] { "Preferences", "Secure Preferences" })
            {
                var pd = CheckPreferencesFile(Path.Combine(profile, pf), $"{browserName} ({profName}/{pf})");
                if (pd != null) yield return pd;
            }
        }
    }

    public IEnumerable<Detection> ScanFirefoxProfiles(string profilesRoot)
    {
        if (!Directory.Exists(profilesRoot)) yield break;
        foreach (var prof in Directory.EnumerateDirectories(profilesRoot))
        {
            var prefsJs = Path.Combine(prof, "prefs.js");
            if (File.Exists(prefsJs))
            {
                var d = CheckFirefoxPrefs(prefsJs, $"Firefox ({Path.GetFileName(prof)})");
                if (d != null) yield return d;
            }
            var extJson = Path.Combine(prof, "extensions.json");
            if (File.Exists(extJson))
            {
                foreach (var d in CheckFirefoxExtensionsJson(extJson, $"Firefox ({Path.GetFileName(prof)})"))
                    yield return d;
            }
        }
    }

    public Detection? CheckFirefoxPrefs(string prefsJsPath, string label)
    {
        try
        {
            var fi = new FileInfo(prefsJsPath);
            if (!fi.Exists || fi.Length > 5 * 1024 * 1024) return null;
            var hits = new List<string>();
            foreach (var line in File.ReadLines(prefsJsPath))
            {
                var m = FirefoxPrefRegex.Match(line);
                if (!m.Success) continue;
                var key = m.Groups[1].Value;
                var val = m.Groups[2].Value;
                if ((key == "browser.startup.homepage" || key == "browser.newtab.url") && MatchHijacker(val) is string dom)
                    hits.Add($"{key}={dom}");
            }
            if (hits.Count == 0) return null;
            return new Detection(DetectionKind.Browser, Severity.Warning, "Browser.FirefoxHijackedPref", prefsJsPath,
                $"{label}: {string.Join(", ", hits.Distinct(StringComparer.OrdinalIgnoreCase))}");
        }
        catch { return null; }
    }

    public IEnumerable<Detection> CheckFirefoxExtensionsJson(string extJsonPath, string label)
    {
        var found = new List<Detection>();
        try
        {
            var fi = new FileInfo(extJsonPath);
            if (!fi.Exists || fi.Length == 0 || fi.Length > 10 * 1024 * 1024) yield break;
            using var doc = JsonDocument.Parse(File.ReadAllText(extJsonPath));
            if (!doc.RootElement.TryGetProperty("addons", out var addons) || addons.ValueKind != JsonValueKind.Array) yield break;
            foreach (var a in addons.EnumerateArray())
            {
                var loc = a.TryGetProperty("location", out var l) ? l.GetString() ?? "" : "";
                var path = a.TryGetProperty("path", out var p) ? p.GetString() ?? "" : "";
                var id = a.TryGetProperty("id", out var i) ? i.GetString() ?? "" : "";
                var name = a.TryGetProperty("defaultLocale", out var dl) && dl.TryGetProperty("name", out var nm) ? nm.GetString() ?? id : id;
                if (loc.StartsWith("winreg-", StringComparison.OrdinalIgnoreCase) && RiskyDirs.Any(path.ToLowerInvariant().Contains))
                    found.Add(new Detection(DetectionKind.Browser, Severity.Suspicious, "Browser.FirefoxSideloadExt", path, $"{label}: \"{name}\" sideload qua Registry ({loc})"));
            }
        }
        catch { yield break; }
        foreach (var d in found) yield return d;
    }

    private static bool IsOfficialStoreUrl(string url) =>
        url.Contains("clients2.google.com", StringComparison.OrdinalIgnoreCase)
        || url.Contains("edge.microsoft.com", StringComparison.OrdinalIgnoreCase);

    public static bool CheckRiskyThirdPartyManifest(string extDir, out string detail)
    {
        detail = "";
        try
        {
            if (!Directory.Exists(extDir)) return false;
            foreach (var verDir in Directory.EnumerateDirectories(extDir).OrderByDescending(d => d))
            {
                var manifest = Path.Combine(verDir, "manifest.json");
                if (!File.Exists(manifest)) continue;
                using var doc = JsonDocument.Parse(File.ReadAllText(manifest));
                var root = doc.RootElement;
                var updateUrl = root.TryGetProperty("update_url", out var uu) && uu.ValueKind == JsonValueKind.String ? uu.GetString() ?? "" : "";
                if (string.IsNullOrEmpty(updateUrl) || IsOfficialStoreUrl(updateUrl)) return false;

                var perms = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var propName in new[] { "permissions", "host_permissions" })
                    if (root.TryGetProperty(propName, out var arr) && arr.ValueKind == JsonValueKind.Array)
                        foreach (var p in arr.EnumerateArray())
                            if (p.ValueKind == JsonValueKind.String && p.GetString() is string ps) perms.Add(ps);

                var risky = DangerousPerms.Where(perms.Contains).ToList();
                if (perms.Contains("cookies") && perms.Contains("<all_urls>")) risky.Add("cookies+<all_urls>");
                if (risky.Count == 0) return false;

                var name = ReadExtensionName(extDir) ?? Path.GetFileName(extDir);
                detail = $"\"{name}\" ngoài Store (update_url={updateUrl}, quyền={string.Join(",", risky)})";
                return true;
            }
        }
        catch { }
        return false;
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
        if (_net != null && _net.IsBlockedDomain(host)) return host;
        return null;
    }
}
