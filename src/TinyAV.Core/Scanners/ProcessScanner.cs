using System.Diagnostics;
using TinyAV.Core.Models;

namespace TinyAV.Core.Scanners;

/// <summary>Phase 1: liệt kê process đang chạy → đường dẫn exe duy nhất → quét Hash/Heuristic/YARA + cờ "chạy từ thư mục người dùng không ký".</summary>
public static class ProcessScanner
{
    private static readonly string[] Risky = { @"\appdata\", @"\temp\", @"\users\public\", @"\programdata\" };

    public static List<string> RunningImages()
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in Process.GetProcesses())
        {
            try
            {
                if (p.Id <= 4) continue;
                var path = p.MainModule?.FileName;
                if (!string.IsNullOrEmpty(path) && File.Exists(path)) set.Add(path!);
            }
            catch { /* tiến trình bảo vệ / 64-bit khác: bỏ qua */ }
            finally { p.Dispose(); }
        }
        return set.ToList();
    }

    public static Detection? CheckRiskyLocation(string path, WhitelistManager wl)
    {
        var lower = path.ToLowerInvariant();
        if (WhitelistManager.IsKnownDevToolPath(path) || !Risky.Any(lower.Contains) || wl.IsPathExcluded(path)) return null;
        var (valid, signer) = SignatureVerifier.Verify(path);
        if (valid) return null;
        return new Detection(DetectionKind.Process, Severity.Suspicious, "Process.UnsignedFromUserDir", path, "Đang chạy từ thư mục người dùng/Temp, không có chữ ký số hợp lệ");
    }
}
