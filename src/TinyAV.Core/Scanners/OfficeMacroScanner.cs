using System.IO.Compression;
using System.Text;
using System.Xml.Linq;
using TinyAV.Core.Models;

namespace TinyAV.Core.Scanners;

/// <summary>
/// Quét & làm sạch macro Office:
/// - OpenXML (.docm, .xlsm, .pptm, .dotm, .xltm, .potm, và .docx/.xlsx/.pptx ngụy trang): kiểm tra vbaProject.bin.
/// - Legacy OLE2 (.doc, .xls, .ppt, .dot, .xlt): kiểm tra dấu hiệu _VBA_PROJECT + chuỗi nguy hiểm.
/// - Gỡ sạch vbaProject.bin khỏi OpenXML mà vẫn giữ nguyên nội dung tài liệu (có backup).
/// </summary>
public sealed class OfficeMacroScanner
{
    public const long MaxFileBytes = 50L * 1024 * 1024;
    public const long MaxVbaBytes = 10L * 1024 * 1024;

    public static readonly HashSet<string> OpenXmlExts = new(StringComparer.OrdinalIgnoreCase)
    { ".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".potm", ".docx", ".xlsx", ".pptx" };

    public static readonly HashSet<string> LegacyExts = new(StringComparer.OrdinalIgnoreCase)
    { ".doc", ".xls", ".ppt", ".dot", ".xlt" };

    private static readonly string[] AutoExecMarkers =
    {
        "autoopen", "auto_open", "document_open", "workbook_open", "autoexec", "autoclose", "document_close"
    };

    private static readonly string[] DangerMarkers =
    {
        "wscript.shell", "createobject", "powershell", "cmd.exe", "urldownloadtofile",
        "msxml2.xmlhttp", "winhttp.winhttprequest", "shell(", "callbyname", "frombase64"
    };

    private readonly WhitelistManager _wl;
    private readonly YaraScanner? _yara;
    private readonly AmsiScanner? _amsi;

    public OfficeMacroScanner(WhitelistManager wl, YaraScanner? yara = null, AmsiScanner? amsi = null)
    {
        _wl = wl;
        _yara = yara;
        _amsi = amsi;
    }

    public static bool IsOfficeFile(string path)
    {
        var ext = Path.GetExtension(path);
        return OpenXmlExts.Contains(ext) || LegacyExts.Contains(ext);
    }

    public static IEnumerable<string> OfficeStartupDirs()
    {
        var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        yield return Path.Combine(appData, @"Microsoft\Word\STARTUP");
        yield return Path.Combine(appData, @"Microsoft\Excel\XLSTART");
        yield return Path.Combine(appData, @"Microsoft\Templates");
    }

    public IEnumerable<Detection> ScanFile(string path)
    {
        if (_wl.IsPathExcluded(path)) yield break;
        var fi = new FileInfo(path);
        if (!fi.Exists || fi.Length == 0 || fi.Length > MaxFileBytes) yield break;

        var ext = fi.Extension.ToLowerInvariant();
        if (OpenXmlExts.Contains(ext))
        {
            foreach (var d in ScanOpenXml(path, ext)) yield return d;
        }
        else if (LegacyExts.Contains(ext))
        {
            foreach (var d in ScanLegacyOle(path)) yield return d;
        }
    }

    private IEnumerable<Detection> ScanOpenXml(string path, string ext)
    {
        var found = new List<Detection>();
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var zip = new ZipArchive(fs, ZipArchiveMode.Read, leaveOpen: false);
            var vbaEntry = zip.Entries.FirstOrDefault(e =>
                e.FullName.EndsWith("/vbaProject.bin", StringComparison.OrdinalIgnoreCase)
                || e.FullName.Equals("vbaProject.bin", StringComparison.OrdinalIgnoreCase));
            if (vbaEntry == null || vbaEntry.Length <= 0 || vbaEntry.Length > MaxVbaBytes) yield break;

            byte[] vbaBytes;
            using (var es = vbaEntry.Open())
            using (var ms = new MemoryStream())
            {
                es.CopyTo(ms);
                vbaBytes = ms.ToArray();
            }

            bool disguised = ext is ".docx" or ".xlsx" or ".pptx";
            bool inStartup = IsInOfficeStartup(path);
            var reasons = new List<string>();
            if (disguised) reasons.Add($"file {ext} chứa {vbaEntry.FullName}");
            if (inStartup) reasons.Add("nằm trong thư mục Startup/Templates của Office");

            var textLower = ExtractPrintableLower(vbaBytes);
            var autoHit = AutoExecMarkers.Where(textLower.Contains).ToList();
            var dangerHit = DangerMarkers.Where(textLower.Contains).ToList();
            if (autoHit.Count > 0 && dangerHit.Count > 0)
                reasons.Add($"auto-exec ({string.Join(",", autoHit.Take(2))}) + lệnh nguy hiểm ({string.Join(",", dangerHit.Take(2))})");

            if (_yara != null)
            {
                foreach (var yd in _yara.ScanBytes(vbaBytes, path, vbaEntry.FullName))
                    reasons.Add(yd.Name);
            }
            if (_amsi != null)
            {
                var ad = _amsi.ScanBuffer(vbaBytes, path + "::" + vbaEntry.FullName);
                if (ad != null) reasons.Add("AMSI phát hiện");
            }

            if (reasons.Count > 0)
            {
                var sev = (dangerHit.Count > 0 || disguised || inStartup) ? Severity.Critical : Severity.Warning;
                found.Add(new Detection(DetectionKind.Heuristic, sev, "Office.Macro.Suspicious", path, string.Join("; ", reasons)));
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            yield break;
        }
        foreach (var d in found) yield return d;
    }

    private IEnumerable<Detection> ScanLegacyOle(string path)
    {
        byte[] data;
        try
        {
            if (new FileInfo(path).Length > 20L * 1024 * 1024) yield break;
            data = File.ReadAllBytes(path);
        }
        catch { yield break; }

        var lower = ExtractPrintableLower(data);
        if (!lower.Contains("_vba_project") && !lower.Contains("vba_project")) yield break;

        var reasons = new List<string>();
        var autoHit = AutoExecMarkers.Where(lower.Contains).ToList();
        var dangerHit = DangerMarkers.Where(lower.Contains).ToList();
        if (autoHit.Count > 0 && dangerHit.Count > 0)
            reasons.Add($"OLE2 macro ({string.Join(",", autoHit.Take(2))} + {string.Join(",", dangerHit.Take(2))})");
        if (IsInOfficeStartup(path))
            reasons.Add("nằm trong thư mục Startup/Templates của Office");

        if (_yara != null)
            foreach (var yd in _yara.ScanBytes(data, path))
                reasons.Add(yd.Name);
        if (_amsi != null)
        {
            var ad = _amsi.ScanBuffer(data, path);
            if (ad != null) reasons.Add("AMSI phát hiện");
        }

        if (reasons.Count > 0)
            yield return new Detection(DetectionKind.Heuristic, Severity.Warning, "Office.LegacyMacro.Suspicious", path, string.Join("; ", reasons));
    }

    private static bool IsInOfficeStartup(string path)
    {
        var lower = path.Replace('/', '\\').ToLowerInvariant();
        return lower.Contains(@"\microsoft\word\startup\")
            || lower.Contains(@"\microsoft\excel\xlstart\")
            || lower.Contains(@"\microsoft\templates\");
    }

    private static string ExtractPrintableLower(byte[] bytes)
    {
        var sb = new StringBuilder(bytes.Length);
        for (int i = 0; i < bytes.Length; i++)
        {
            byte b = bytes[i];
            if (b >= 32 && b < 127) sb.Append((char)b);
            else if (b != 0) sb.Append(' ');
        }
        return sb.ToString().ToLowerInvariant();
    }

    /// <summary>Sao lưu file gốc và gỡ sạch vbaProject.bin / vbaData.xml / rels khỏi file OpenXML mà giữ nguyên nội dung.</summary>
    public static (bool Success, string Message) SanitizeOpenXml(string path, string backupDir)
    {
        if (!File.Exists(path)) return (false, "File không tồn tại");
        if (!OpenXmlExts.Contains(Path.GetExtension(path)))
            return (false, "Chỉ hỗ trợ gỡ macro giữ nguyên file cho OpenXML (.docm/.xlsm/.pptm/.docx/.xlsx/.pptx); file cũ hãy Cách ly.");

        Directory.CreateDirectory(backupDir);
        var bk = Path.Combine(backupDir, $"office_{DateTime.Now:yyyyMMdd_HHmmss}_{Path.GetFileName(path)}");
        File.Copy(path, bk, true);

        var tmp = path + ".tinyav_clean.tmp";
        int removed = 0;
        try
        {
            using (var srcFs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var srcZip = new ZipArchive(srcFs, ZipArchiveMode.Read))
            using (var dstFs = new FileStream(tmp, FileMode.Create, FileAccess.Write, FileShare.None))
            using (var dstZip = new ZipArchive(dstFs, ZipArchiveMode.Create))
            {
                foreach (var entry in srcZip.Entries)
                {
                    var name = entry.FullName;
                    if (name.EndsWith("/vbaProject.bin", StringComparison.OrdinalIgnoreCase)
                        || name.Equals("vbaProject.bin", StringComparison.OrdinalIgnoreCase)
                        || name.EndsWith("/vbaData.xml", StringComparison.OrdinalIgnoreCase)
                        || name.Equals("vbaData.xml", StringComparison.OrdinalIgnoreCase))
                    {
                        removed++;
                        continue;
                    }

                    var newEntry = dstZip.CreateEntry(name, CompressionLevel.Optimal);
                    using var es = entry.Open();
                    using var ns = newEntry.Open();

                    if (name.EndsWith(".rels", StringComparison.OrdinalIgnoreCase))
                    {
                        var xml = XDocument.Load(es);
                        xml.Descendants()
                            .Where(el => el.Name.LocalName == "Relationship"
                                && ((string?)el.Attribute("Target") ?? "").IndexOf("vbaProject", StringComparison.OrdinalIgnoreCase) >= 0)
                            .Remove();
                        xml.Save(ns);
                    }
                    else if (name.Equals("[Content_Types].xml", StringComparison.OrdinalIgnoreCase))
                    {
                        var xml = XDocument.Load(es);
                        xml.Descendants()
                            .Where(el => el.Name.LocalName == "Override"
                                && (((string?)el.Attribute("PartName") ?? "").IndexOf("vbaProject.bin", StringComparison.OrdinalIgnoreCase) >= 0
                                    || ((string?)el.Attribute("PartName") ?? "").IndexOf("vbaData.xml", StringComparison.OrdinalIgnoreCase) >= 0))
                            .Remove();
                        foreach (var ov in xml.Descendants().Where(el => el.Name.LocalName == "Override"))
                        {
                            var ct = (string?)ov.Attribute("ContentType");
                            if (ct != null && ct.Contains(".macroEnabled."))
                                ov.SetAttributeValue("ContentType", ct.Replace(".macroEnabled.", ".document.").Replace("sheet.document.", "sheet.").Replace("presentation.document.", "presentation."));
                        }
                        xml.Save(ns);
                    }
                    else
                    {
                        es.CopyTo(ns);
                    }
                }
            }
            File.Delete(path);
            File.Move(tmp, path);
            return removed > 0
                ? (true, $"Đã gỡ sạch {removed} thành phần macro (giữ nguyên tài liệu, backup tại {Path.GetFileName(bk)})")
                : (true, "File không chứa vbaProject.bin");
        }
        catch (Exception ex)
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
            return (false, ex.Message);
        }
    }
}
