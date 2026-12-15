using System.Text.Json;
using System.Text.Json.Serialization;

namespace TinyAV.Core.Scanners;

public sealed class AdwIndicators
{
    [JsonPropertyName("version")] public string Version { get; set; } = "";
    [JsonPropertyName("paths")] public List<string> Paths { get; set; } = new();
    [JsonPropertyName("registry_keys")] public List<string> RegistryKeys { get; set; } = new();
    [JsonPropertyName("browser_extensions")] public List<string> BrowserExtensions { get; set; } = new();
    [JsonPropertyName("blocked_signers")] public List<string> BlockedSigners { get; set; } = new();
    [JsonPropertyName("hijacker_domains")] public List<string> HijackerDomains { get; set; } = new();

    /// <summary>Đọc file (nếu có, lỗi JSON thì bỏ qua) và luôn gộp danh sách built-in.</summary>
    public static AdwIndicators Load(string? path)
    {
        AdwIndicators ind = new();
        try { if (path != null && File.Exists(path)) ind = JsonSerializer.Deserialize<AdwIndicators>(File.ReadAllText(path)) ?? new(); }
        catch (Exception e) { AppLog.Warn("adw_indicators.json lỗi, dùng danh sách built-in: " + e.Message); }
        return BuiltinIndicators.Merge(ind);
    }
}
