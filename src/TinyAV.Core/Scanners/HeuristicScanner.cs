using TinyAV.Core.Models;

namespace TinyAV.Core.Scanners;

/// <summary>Engine 3 (D32): chữ ký số, double-extension/RLO, LNK, autorun.inf, entropy + IAT theo Risk Score.</summary>
public sealed class HeuristicScanner
{
    public const int Threshold = 50;
    private readonly WhitelistManager _wl;
    public HeuristicScanner(WhitelistManager wl) => _wl = wl;

    private static readonly string[] DecoyExt = { ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".jpeg", ".png", ".txt", ".mp3", ".mp4", ".zip", ".rar", ".ppt", ".pptx" };
    private static readonly string[] ExecExt = { ".exe", ".scr", ".com", ".bat", ".cmd", ".pif", ".vbs", ".js" }; // .lnk bỏ ra: "x.docx.lnk" là shortcut Recent hợp lệ; LNK độc hại được bắt bằng LnkParser
    private static readonly string[] RiskyDirs = { "\\appdata\\", "\\temp\\", "\\users\\public\\", "\\downloads\\", "\\programdata\\" };

    public static bool HasDoubleExtension(string fileName)
    {
        var name = fileName.ToLowerInvariant();
        string ext = Path.GetExtension(name);
        if (!ExecExt.Contains(ext)) return false;
        string inner = Path.GetExtension(Path.GetFileNameWithoutExtension(name));
        return DecoyExt.Contains(inner);
    }

    public static bool HasRlo(string fileName) => fileName.Contains('\u202E');

    public IEnumerable<Detection> ScanFile(string path)
    {
        if (_wl.IsPathExcluded(path)) yield break;
        string fileName = Path.GetFileName(path);
        string ext = Path.GetExtension(path).ToLowerInvariant();
        string lower = path.ToLowerInvariant();
        if (WhitelistManager.IsKnownDevToolPath(path)) yield break; // Store apps & dev toolchains (Git bash, Playwright, Python...)

        if (HasRlo(fileName))
            yield return new(DetectionKind.Heuristic, Severity.Critical, "Heuristic.RLO.Spoof", path, "Tên file chứa ký tự RLO (U+202E)");
        else if (HasDoubleExtension(fileName))
            yield return new(DetectionKind.Heuristic, Severity.Warning, "Heuristic.DoubleExtension", path, "Đuôi kép giả tài liệu");

        if (ext == ".lnk")
        {
            var info = LnkParser.Parse(path);
            if (info != null && LnkParser.IsMalicious(info, out var reason))
                yield return new(DetectionKind.Usb, Severity.Critical, "Heuristic.MaliciousLnk", path, reason);
            yield break;
        }

        if (fileName.Equals("autorun.inf", StringComparison.OrdinalIgnoreCase) && Path.GetPathRoot(path)?.Length <= 3)
            yield return new(DetectionKind.Usb, Severity.Warning, "Heuristic.Autorun", path, "autorun.inf ở gốc ổ đĩa");

        if (ext is not (".exe" or ".dll" or ".scr" or ".sys")) yield break;
        var fi = new FileInfo(path);
        if (!fi.Exists || fi.Length > HashScanner.MaxSize || fi.Length < 512) yield break;

        var (valid, signer) = SignatureVerifier.Verify(path);
        if (valid && _wl.IsSignerTrusted(signer)) yield break;

        var pe = PeAnalyzer.Analyze(path);
        if (!pe.IsPe) yield break;

        int score = 0; var reasons = new List<string>();
        bool inSystem = lower.StartsWith(@"c:\windows\");
        bool inRisky = RiskyDirs.Any(lower.Contains);
        if (!valid) { score += 15; reasons.Add("không có chữ ký số hợp lệ"); }
        if (!valid && inSystem) { score += 35; reasons.Add("nằm trong thư mục hệ thống nhưng không ký"); }
        if (!valid && inRisky) { score += 10; reasons.Add("chạy từ thư mục rủi ro"); }
        if (pe.MaxEntropy > 7.2) { score += 20; reasons.Add($"entropy cao {pe.MaxEntropy:F2}"); }
        if (!valid && pe.InjectionApis >= 3) { score += 30; reasons.Add($"{pe.InjectionApis} API injection"); }

        if (score >= Threshold)
            yield return new(DetectionKind.Heuristic, score >= 80 ? Severity.Critical : Severity.Suspicious,
                "Heuristic.RiskScore", path, $"score={score}: {string.Join("; ", reasons)}");
    }
}
