using System.IO.Compression;
using TinyAV.Core.Models;

namespace TinyAV.Core.Scanners;

/// <summary>Quét nội dung file thực thi/script bên trong gói .zip (giới hạn kích thước & số entry chống zip bomb).</summary>
public sealed class ArchiveScanner
{
    public const long MaxZipBytes = 50L * 1024 * 1024;
    public const long MaxEntryBytes = 10L * 1024 * 1024;
    public const int MaxEntries = 50;

    private readonly HashScanner _hash;
    private readonly WhitelistManager _wl;
    private readonly YaraScanner? _yara;
    private readonly AmsiScanner? _amsi;

    public ArchiveScanner(HashScanner hash, WhitelistManager wl, YaraScanner? yara = null, AmsiScanner? amsi = null)
    {
        _hash = hash;
        _wl = wl;
        _yara = yara;
        _amsi = amsi;
    }

    public static bool IsArchive(string path) =>
        Path.GetExtension(path).Equals(".zip", StringComparison.OrdinalIgnoreCase);

    public IEnumerable<Detection> ScanZip(string zipPath)
    {
        if (_wl.IsPathExcluded(zipPath)) yield break;
        var fi = new FileInfo(zipPath);
        if (!fi.Exists || fi.Length == 0 || fi.Length > MaxZipBytes) yield break;

        var found = new List<Detection>();
        try
        {
            using var fs = new FileStream(zipPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var zip = new ZipArchive(fs, ZipArchiveMode.Read, leaveOpen: false);
            int scanned = 0;
            bool skipYara = WhitelistManager.IsKnownDevToolPath(zipPath);
            foreach (var entry in zip.Entries)
            {
                if (string.IsNullOrEmpty(entry.Name)) continue;
                if (entry.Length <= 0 || entry.Length > MaxEntryBytes) continue;
                var fullLower = entry.FullName.Replace('\\', '/').ToLowerInvariant();
                if (fullLower.Contains("/doc/html/") || fullLower.StartsWith("doc/html/")) continue;

                var entryName = entry.Name;
                bool relevant = HashScanner.ShouldScan(entryName) || AmsiScanner.ShouldScan(entryName)
                    || HeuristicScanner.HasDoubleExtension(entryName) || HeuristicScanner.HasRlo(entryName);
                if (!relevant) continue;

                if (++scanned > MaxEntries) break;

                if (HeuristicScanner.HasRlo(entryName))
                    found.Add(new Detection(DetectionKind.Heuristic, Severity.Critical, "Heuristic.RLO.Spoof", zipPath, $"Trong archive: {entry.FullName} (chứa ký tự RLO)"));
                else if (HeuristicScanner.HasDoubleExtension(entryName))
                    found.Add(new Detection(DetectionKind.Heuristic, Severity.Warning, "Heuristic.DoubleExtension", zipPath, $"Trong archive: {entry.FullName} (đuôi kép giả tài liệu)"));

                var data = ReadBounded(entry, MaxEntryBytes);
                if (data == null || data.Length == 0) continue;

                var hd = _hash.ScanBytes(data, zipPath, $"Trong archive: {entry.FullName}");
                if (hd != null) { found.Add(hd); continue; }

                bool yaraHit = false;
                if (!skipYara && _yara != null)
                {
                    foreach (var yd in _yara.ScanBytes(data, zipPath, entry.FullName))
                    {
                        found.Add(yd);
                        yaraHit = true;
                    }
                }

                if (!yaraHit && _amsi != null)
                {
                    var ad = _amsi.ScanBuffer(data, zipPath + "::" + entry.FullName);
                    if (ad != null)
                        found.Add(ad with { Target = zipPath, Detail = $"Trong archive: {entry.FullName} — {ad.Detail}" });
                }
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            yield break;
        }

        foreach (var d in found) yield return d;
    }

    private static byte[]? ReadBounded(ZipArchiveEntry entry, long maxBytes)
    {
        using var s = entry.Open();
        using var ms = new MemoryStream();
        var buf = new byte[65536];
        long total = 0;
        int n;
        while ((n = s.Read(buf, 0, buf.Length)) > 0)
        {
            total += n;
            if (total > maxBytes) return null; // chống zip bomb giả header
            ms.Write(buf, 0, n);
        }
        return ms.ToArray();
    }
}
