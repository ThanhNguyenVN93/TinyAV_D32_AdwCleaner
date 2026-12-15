using SharpCompress.Archives;
using TinyAV.Core.Models;

namespace TinyAV.Core.Scanners;

/// <summary>Quét nội dung file thực thi/script bên trong gói nén (.zip, .7z, .rar, .tar, .gz, .bz2, .xz) có giới hạn kích thước & số entry chống archive bomb.</summary>
public sealed class ArchiveScanner
{
    public const long MaxArchiveBytes = 50L * 1024 * 1024;
    public const long MaxEntryBytes = 10L * 1024 * 1024;
    public const int MaxEntries = 50;

    public static readonly HashSet<string> Extensions = new(StringComparer.OrdinalIgnoreCase)
    { ".zip", ".7z", ".rar", ".tar", ".gz", ".tgz", ".bz2", ".xz" };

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
        Extensions.Contains(Path.GetExtension(path));

    public IEnumerable<Detection> ScanZip(string archivePath) => ScanArchive(archivePath);

    public IEnumerable<Detection> ScanArchive(string archivePath)
    {
        if (_wl.IsPathExcluded(archivePath)) yield break;
        var fi = new FileInfo(archivePath);
        if (!fi.Exists || fi.Length == 0 || fi.Length > MaxArchiveBytes) yield break;

        var found = new List<Detection>();
        try
        {
            using var fs = new FileStream(archivePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var archive = ArchiveFactory.Open(fs);
            int scanned = 0;
            bool skipYara = WhitelistManager.IsKnownDevToolPath(archivePath);
            foreach (var entry in archive.Entries)
            {
                if (entry.IsDirectory || entry.IsEncrypted || string.IsNullOrEmpty(entry.Key)) continue;
                if (entry.Size <= 0 || entry.Size > MaxEntryBytes) continue;

                var fullKey = entry.Key!;
                var fullLower = fullKey.Replace('\\', '/').ToLowerInvariant();
                if (fullLower.Contains("/doc/html/") || fullLower.StartsWith("doc/html/")) continue;

                var entryName = Path.GetFileName(fullKey);
                bool relevant = HashScanner.ShouldScan(entryName) || AmsiScanner.ShouldScan(entryName)
                    || HeuristicScanner.HasDoubleExtension(entryName) || HeuristicScanner.HasRlo(entryName);
                if (!relevant) continue;

                if (++scanned > MaxEntries) break;

                if (HeuristicScanner.HasRlo(entryName))
                    found.Add(new Detection(DetectionKind.Heuristic, Severity.Critical, "Heuristic.RLO.Spoof", archivePath, $"Trong archive: {fullKey} (chứa ký tự RLO)"));
                else if (HeuristicScanner.HasDoubleExtension(entryName))
                    found.Add(new Detection(DetectionKind.Heuristic, Severity.Warning, "Heuristic.DoubleExtension", archivePath, $"Trong archive: {fullKey} (đuôi kép giả tài liệu)"));

                var data = ReadBounded(entry, MaxEntryBytes);
                if (data == null || data.Length == 0) continue;

                var hd = _hash.ScanBytes(data, archivePath, $"Trong archive: {fullKey}");
                if (hd != null) { found.Add(hd); continue; }

                bool yaraHit = false;
                if (!skipYara && _yara != null)
                {
                    foreach (var yd in _yara.ScanBytes(data, archivePath, fullKey))
                    {
                        found.Add(yd);
                        yaraHit = true;
                    }
                }

                if (!yaraHit && _amsi != null)
                {
                    var ad = _amsi.ScanBuffer(data, archivePath + "::" + fullKey);
                    if (ad != null)
                        found.Add(ad with { Target = archivePath, Detail = $"Trong archive: {fullKey} — {ad.Detail}" });
                }
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or InvalidDataException or SharpCompress.Common.ArchiveException or SharpCompress.Common.CryptographicException)
        {
            yield break;
        }

        foreach (var d in found) yield return d;
    }

    private static byte[]? ReadBounded(IArchiveEntry entry, long maxBytes)
    {
        using var s = entry.OpenEntryStream();
        using var ms = new MemoryStream();
        var buf = new byte[65536];
        long total = 0;
        int n;
        while ((n = s.Read(buf, 0, buf.Length)) > 0)
        {
            total += n;
            if (total > maxBytes) return null; // chống archive bomb giả header
            ms.Write(buf, 0, n);
        }
        return ms.ToArray();
    }
}
