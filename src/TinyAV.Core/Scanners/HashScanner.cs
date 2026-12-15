using System.Security.Cryptography;
using TinyAV.Core.Db;
using TinyAV.Core.Models;

namespace TinyAV.Core.Scanners;

public sealed class HashScanner
{
    public static readonly HashSet<string> Extensions = new(StringComparer.OrdinalIgnoreCase)
    { ".exe", ".dll", ".sys", ".scr", ".msi", ".com", ".ps1", ".vbs", ".js", ".bat", ".cmd", ".jar", ".lnk" };

    public const long MaxSize = 100L * 1024 * 1024;
    private readonly ThreatDb _db;
    private readonly WhitelistManager _wl;

    public HashScanner(ThreatDb db, WhitelistManager wl) { _db = db; _wl = wl; }

    public static bool ShouldScan(string path) => Extensions.Contains(Path.GetExtension(path));

    public static byte[] ComputeSha256(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 65536, FileOptions.SequentialScan);
        return TinyAV.Core.Compat.Sha256(fs);
    }

    /// <summary>Đọc file 1 lần, tính cả SHA-256 và MD5.</summary>
    public static (byte[] Sha256, byte[] Md5) ComputeBoth(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 65536, FileOptions.SequentialScan);
        using var sha = SHA256.Create(); using var md5 = MD5.Create();
        var buf = new byte[65536]; int n;
        while ((n = fs.Read(buf, 0, buf.Length)) > 0) { sha.TransformBlock(buf, 0, n, null, 0); md5.TransformBlock(buf, 0, n, null, 0); }
        sha.TransformFinalBlock(buf, 0, 0); md5.TransformFinalBlock(buf, 0, 0);
        return (sha.Hash!, md5.Hash!);
    }

    public Detection? ScanBytes(byte[] data, string targetPath, string? detailPrefix = null)
    {
        if (data.Length == 0 || data.Length > MaxSize) return null;
        byte[] hash, md5;
        using (var sha = SHA256.Create()) hash = sha.ComputeHash(data);
        using (var m = MD5.Create()) md5 = m.ComputeHash(data);
        var hex = TinyAV.Core.Compat.ToHex(hash).ToLowerInvariant();
        if (_wl.IsHashTrusted(hex)) return null;
        var info = _db.Lookup(hash) ?? _db.LookupMd5(md5, data.Length);
        if (info == null) return null;
        var sev = info.Severity >= 3 ? Severity.Critical : info.Severity == 1 ? Severity.Warning : Severity.Critical;
        var detail = string.IsNullOrEmpty(detailPrefix) ? $"source={info.Source}" : $"{detailPrefix}; source={info.Source}";
        return new Detection(DetectionKind.Hash, sev, info.Family ?? "Malware.Generic", targetPath, detail, hex);
    }

    public Detection? ScanFile(string path)
    {
        try
        {
            if (_wl.IsPathExcluded(path)) return null;
            var fi = new FileInfo(path);
            if (!fi.Exists || fi.Length > MaxSize || fi.Length == 0) return null;
            var (hash, md5) = ComputeBoth(path);
            var hex = TinyAV.Core.Compat.ToHex(hash).ToLowerInvariant();
            if (_wl.IsHashTrusted(hex)) return null;
            var info = _db.Lookup(hash) ?? _db.LookupMd5(md5, fi.Length);   // MD5+size: định dạng ClamAV
            if (info == null) return null;
            var sev = info.Severity >= 3 ? Severity.Critical : info.Severity == 1 ? Severity.Warning : Severity.Critical;
            return new Detection(DetectionKind.Hash, sev, info.Family ?? "Malware.Generic", path, $"source={info.Source}", hex);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return null; }
    }
}
