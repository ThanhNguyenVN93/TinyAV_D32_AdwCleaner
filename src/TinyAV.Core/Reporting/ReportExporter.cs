using System.Net;
using System.Text;
using TinyAV.Core.Models;

namespace TinyAV.Core.Reporting;

/// <summary>Xuất báo cáo HTML gọn nhẹ sau khi quét.</summary>
public static class ReportExporter
{
    public static string ExportHtml(string outPath, string scanTitle, long filesChecked, TimeSpan elapsed, IReadOnlyList<Detection> detections)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(outPath))!);
        var sb = new StringBuilder();
        sb.AppendLine("<!DOCTYPE html><html lang=\"vi\"><head><meta charset=\"utf-8\"><title>TinyAV Report</title>");
        sb.AppendLine("<style>body{font-family:Segoe UI,Arial,sans-serif;background:#f5f7fa;color:#1f2937;margin:24px;}h1{margin:0 0 8px;}");
        sb.AppendLine(".card{background:#fff;border-radius:8px;padding:18px;box-shadow:0 1px 4px rgba(0,0,0,.08);margin-bottom:16px;}");
        sb.AppendLine("table{width:100%;border-collapse:collapse;font-size:13px;}th,td{padding:8px 10px;border-bottom:1px solid #e5e7eb;text-align:left;vertical-align:top;}th{background:#f9fafb;}");
        sb.AppendLine(".badge{padding:2px 8px;border-radius:4px;font-weight:600;font-size:11px;display:inline-block;}.Critical{background:#fee2e2;color:#b91c1c;}.Warning{background:#ffedd5;color:#c2410c;}.Suspicious{background:#e5e7eb;color:#374151;}</style></head><body>");
        sb.AppendLine($"<div class=\"card\"><h1>TinyAV — Báo cáo quét</h1><div><strong>Chế độ:</strong> {E(scanTitle)} &nbsp;|&nbsp; <strong>Thời gian:</strong> {DateTime.Now:yyyy-MM-dd HH:mm:ss} &nbsp;|&nbsp; <strong>Đã kiểm tra:</strong> {filesChecked:N0} file ({elapsed.TotalSeconds:F1}s) &nbsp;|&nbsp; <strong>Phát hiện:</strong> {detections.Count}</div></div>");
        sb.AppendLine("<div class=\"card\">");
        if (detections.Count == 0)
            sb.AppendLine("<p>Không phát hiện mối đe dọa nào.</p>");
        else
        {
            sb.AppendLine("<table><thead><tr><th>Mức độ</th><th>Loại</th><th>Phát hiện</th><th>Đối tượng</th><th>Chi tiết</th></tr></thead><tbody>");
            foreach (var d in detections)
                sb.AppendLine($"<tr><td><span class=\"badge {E(d.Severity.ToString())}\">{E(d.Severity.ToString())}</span></td><td>{E(d.Kind.ToString())}</td><td>{E(d.Name)}</td><td><code>{E(d.Target)}</code></td><td>{E(d.Detail ?? "")}</td></tr>");
            sb.AppendLine("</tbody></table>");
        }
        sb.AppendLine("</div></body></html>");
        File.WriteAllText(outPath, sb.ToString(), new UTF8Encoding(false));
        return outPath;
    }

    private static string E(string s) => WebUtility.HtmlEncode(s);
}
