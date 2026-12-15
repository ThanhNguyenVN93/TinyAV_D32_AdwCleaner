using System.Text;
using System.Text.RegularExpressions;
using TinyAV.Core.Models;

namespace TinyAV.Core.Scanners;

/// <summary>Quét PDF nhẹ: phát hiện /Launch (chạy lệnh ngoài) hoặc /JavaScript kết hợp /OpenAction//AA.</summary>
public sealed class PdfScanner
{
    public const long MaxFileBytes = 10L * 1024 * 1024;
    private static readonly Regex TagLaunch = new(@"/Launch\b", RegexOptions.Compiled);
    private static readonly Regex TagJs = new(@"(/JavaScript|/JS)\b", RegexOptions.Compiled);
    private static readonly Regex TagAuto = new(@"(/OpenAction|/AA)\b", RegexOptions.Compiled);
    private static readonly string[] SuspiciousJsMarkers =
    {
        "eval(", "unescape(", "fromcharcode", "launchurl", "exportdataobject", "submitform",
        "util.printf", "http://", "https://", "powershell", "cmd.exe", "wscript", "activexobject"
    };

    private readonly WhitelistManager _wl;
    private readonly YaraScanner? _yara;
    private readonly AmsiScanner? _amsi;

    public PdfScanner(WhitelistManager wl, YaraScanner? yara = null, AmsiScanner? amsi = null)
    {
        _wl = wl;
        _yara = yara;
        _amsi = amsi;
    }

    public static bool IsPdf(string path) =>
        Path.GetExtension(path).Equals(".pdf", StringComparison.OrdinalIgnoreCase);

    public IEnumerable<Detection> ScanFile(string path)
    {
        if (!IsPdf(path) || _wl.IsPathExcluded(path)) yield break;
        byte[] data;
        try
        {
            var fi = new FileInfo(path);
            if (!fi.Exists || fi.Length < 16 || fi.Length > MaxFileBytes) yield break;
            data = File.ReadAllBytes(path);
        }
        catch { yield break; }

        if (!(data[0] == '%' && data[1] == 'P' && data[2] == 'D' && data[3] == 'F')) yield break;

        var text = Encoding.ASCII.GetString(data);
        var lower = text.ToLowerInvariant();
        bool hasLaunch = TagLaunch.IsMatch(text);
        bool hasJs = TagJs.IsMatch(text);
        bool hasAuto = TagAuto.IsMatch(text);
        bool hasSuspiciousJs = hasJs && hasAuto && SuspiciousJsMarkers.Any(lower.Contains);

        var reasons = new List<string>();
        if (hasLaunch) reasons.Add("/Launch (chạy file/lệnh ngoài)");
        if (hasSuspiciousJs) reasons.Add("/JavaScript + /OpenAction đáng ngờ");

        if (reasons.Count == 0) yield break;

        if (_yara != null)
            foreach (var yd in _yara.ScanBytes(data, path)) reasons.Add(yd.Name);
        if (_amsi != null)
        {
            var ad = _amsi.ScanBuffer(data, path);
            if (ad != null) reasons.Add("AMSI phát hiện");
        }

        yield return new Detection(DetectionKind.Heuristic, hasLaunch ? Severity.Critical : Severity.Warning,
            "PDF.SuspiciousAction", path, string.Join("; ", reasons));
    }
}
