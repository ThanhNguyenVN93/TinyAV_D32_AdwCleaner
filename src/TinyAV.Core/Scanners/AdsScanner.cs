using System.Runtime.InteropServices;
using TinyAV.Core.Models;

namespace TinyAV.Core.Scanners;

/// <summary>
/// Kiểm tra NTFS Alternate Data Streams (ADS):
/// - Phát hiện luồng ẩn chứa PE (MZ) hoặc đuôi thực thi/script (vd: note.txt:evil.exe).
/// - Đọc :Zone.Identifier để lấy HostUrl nguồn tải về.
/// </summary>
public static class AdsScanner
{
    private static readonly HashSet<string> BenignStreams = new(StringComparer.OrdinalIgnoreCase)
    {
        "::$DATA", ":Zone.Identifier:$DATA", ":SmartScreen:$DATA", ":encryptable:$DATA", ":favicon:$DATA"
    };

    public static IEnumerable<string> EnumerateAlternateStreams(string filePath)
    {
        var list = new List<string>();
        var h = FindFirstStreamW(filePath, 0, out var data, 0);
        if (h == IntPtr.Zero || h == new IntPtr(-1)) return list;
        try
        {
            do
            {
                var name = data.cStreamName;
                if (!string.IsNullOrEmpty(name) && !BenignStreams.Contains(name))
                    list.Add(name);
            } while (FindNextStreamW(h, out data));
        }
        finally { FindClose(h); }
        return list;
    }

    public static IEnumerable<Detection> ScanFile(string filePath, WhitelistManager wl)
    {
        if (wl.IsPathExcluded(filePath)) yield break;
        IEnumerable<string> streams;
        try { streams = EnumerateAlternateStreams(filePath); }
        catch { yield break; }

        foreach (var s in streams)
        {
            // s có dạng ":name:$DATA"
            var cleanName = s.TrimStart(':');
            int idx = cleanName.LastIndexOf(":$DATA", StringComparison.OrdinalIgnoreCase);
            if (idx > 0) cleanName = cleanName.Substring(0, idx);
            var fullStream = filePath + ":" + cleanName;

            bool execExt = HashScanner.ShouldScan("x" + Path.GetExtension(cleanName));
            bool isPe = HasMzHeader(fullStream);
            if (execExt || isPe)
            {
                yield return new Detection(DetectionKind.Heuristic, isPe ? Severity.Critical : Severity.Warning,
                    "ADS.HiddenPayload", fullStream, $"Luồng ẩn NTFS ADS ({(isPe ? "chứa PE/MZ" : "đuôi thực thi")})");
            }
        }
    }

    public static bool DeleteStream(string streamPath) => DeleteFileW(streamPath);

    public static string? ReadZoneHostUrl(string filePath)
    {
        try
        {
            var zi = filePath + ":Zone.Identifier";
            using var fs = new FileStream(zi, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            using var sr = new StreamReader(fs);
            string? line;
            while ((line = sr.ReadLine()) != null)
            {
                if (line.StartsWith("HostUrl=", StringComparison.OrdinalIgnoreCase))
                    return line.Substring(8).Trim();
            }
        }
        catch { }
        return null;
    }

    private static bool HasMzHeader(string streamPath)
    {
        try
        {
            using var fs = new FileStream(streamPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            int b0 = fs.ReadByte(), b1 = fs.ReadByte();
            return b0 == 'M' && b1 == 'Z';
        }
        catch { return false; }
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WIN32_FIND_STREAM_DATA
    {
        public long StreamSize;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 296)]
        public string cStreamName;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr FindFirstStreamW(string lpFileName, int InfoLevel, out WIN32_FIND_STREAM_DATA lpFindStreamData, uint dwFlags);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool FindNextStreamW(IntPtr hFindStream, out WIN32_FIND_STREAM_DATA lpFindStreamData);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool FindClose(IntPtr hFindFile);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool DeleteFileW(string lpFileName);
}
