using TinyAV.Core.Models;
using TinyAV.Core.Yara;

namespace TinyAV.Core.Scanners;

/// <summary>Engine 2: YARA cho file trong điểm nóng. Có timeout/giới hạn kích thước; bỏ qua file ký số tin cậy.</summary>
public sealed class YaraScanner
{
    public static readonly HashSet<string> Extensions = new(StringComparer.OrdinalIgnoreCase)
    { ".exe", ".dll", ".scr", ".com", ".sys", ".ps1", ".vbs", ".js", ".bat", ".cmd", ".hta", ".jar", ".lnk", ".msi" };

    /// <summary>File lớn hơn mức này bỏ qua YARA (hiệu năng); vẫn có Hash + Heuristic.</summary>
    public const long MaxFileBytes = 5L * 1024 * 1024;
    private readonly YaraRuleSet _rules; private readonly WhitelistManager _wl;
    public int RuleCount => _rules.Loaded;
    public YaraScanner(YaraRuleSet rules, WhitelistManager wl) { _rules = rules; _wl = wl; }

    public static YaraScanner? TryLoad(string rulesPath, WhitelistManager wl)
    {
        if (!File.Exists(rulesPath)) return null;
        var set = YaraRuleSet.LoadFile(rulesPath);
        return set.Loaded == 0 ? null : new YaraScanner(set, wl);
    }

    public IEnumerable<Detection> ScanBytes(byte[] data, string targetPath, string? entryName = null)
    {
        if (data.Length == 0 || data.Length > MaxFileBytes) yield break;
        var hits = _rules.Scan(data);
        if (hits.Count == 0) yield break;
        foreach (var h in hits)
        {
            var desc = string.IsNullOrEmpty(entryName) ? h.Description : $"Trong archive: {entryName}" + (string.IsNullOrEmpty(h.Description) ? "" : $"; {h.Description}");
            yield return new Detection(DetectionKind.Yara, h.Score >= 75 ? Severity.Critical : Severity.Warning, "YARA." + h.Rule, targetPath, desc);
        }
    }

    public IEnumerable<Detection> ScanFile(string path)
    {
        if (!Extensions.Contains(Path.GetExtension(path)) || _wl.IsPathExcluded(path)) yield break;
        List<YaraMatch> hits;
        try
        {
            var fi = new FileInfo(path);
            if (!fi.Exists || fi.Length == 0 || fi.Length > MaxFileBytes) yield break;
            // File có chữ ký số hợp lệ (nhúng hoặc catalog) bỏ qua YARA: nhanh hơn nhiều và tránh báo nhầm phần mềm thương mại.
            // Đánh đổi: mã độc ký bằng chứng chỉ bị đánh cắp chỉ bị bắt bởi hash/cloud, không bởi YARA.
            var (valid, signer) = SignatureVerifier.Verify(path);
            if (valid) yield break;
            hits = _rules.ScanFile(path);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { yield break; }
        if (hits.Count == 0) yield break;
        foreach (var h in hits)
            yield return new Detection(DetectionKind.Yara, h.Score >= 75 ? Severity.Critical : Severity.Warning, "YARA." + h.Rule, path, h.Description);
    }
}
