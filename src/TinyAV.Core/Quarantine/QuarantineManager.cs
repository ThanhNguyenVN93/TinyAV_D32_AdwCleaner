using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using TinyAV.Core.Scanners;

namespace TinyAV.Core.Quarantine;

public sealed class QuarantineItem
{
    public string Id { get; set; } = "";
    public string OriginalPath { get; set; } = "";
    public string Sha256 { get; set; } = "";
    public string DetectionName { get; set; } = "";
    public DateTimeOffset QuarantinedAt { get; set; }
    public int OriginalAttributes { get; set; }
}

/// <summary>Cách ly: kill process giữ file → mã hóa AES-CBC+HMAC → .quar + .meta.json. Restore giải mã và whitelist.</summary>
public sealed class QuarantineManager
{
    // Khóa cố định chỉ nhằm tránh AV khác quét nhầm & file tự chạy lại — không phải bảo mật bí mật.
    private static readonly byte[] Key = Compat.Sha256(System.Text.Encoding.UTF8.GetBytes("TinyAV.Quarantine.v1"));
    private readonly string _dir;
    private readonly WhitelistManager _wl;

    public string RegBackupDir => Path.Combine(_dir, "RegBackup");

    public QuarantineManager(string dir, WhitelistManager wl)
    {
        _dir = dir; _wl = wl;
        Directory.CreateDirectory(_dir);
    }

    private string QuarPath(string id) => Path.Combine(_dir, id + ".quar");
    private string MetaPath(string id) => Path.Combine(_dir, id + ".meta.json");

    public static int KillProcessesUsing(string path)
    {
        int n = 0;
        foreach (var p in Process.GetProcesses())
        {
            try
            {
                if (p.Id == Process.GetCurrentProcess().Id) continue;
                if (string.Equals(p.MainModule?.FileName, path, StringComparison.OrdinalIgnoreCase)) { p.Kill(); p.WaitForExit(3000); n++; }
            }
            catch { }
            finally { p.Dispose(); }
        }
        return n;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool MoveFileEx(string existing, string? newName, int flags);

    public QuarantineItem Quarantine(string path, string detectionName)
    {
        KillProcessesUsing(path);
        var item = new QuarantineItem
        {
            Id = Guid.NewGuid().ToString(), OriginalPath = path, DetectionName = detectionName,
            QuarantinedAt = DateTimeOffset.Now, OriginalAttributes = (int)File.GetAttributes(path),
            Sha256 = Compat.ToHex(HashScanner.ComputeSha256(path)).ToLowerInvariant()
        };
        var data = File.ReadAllBytes(path);
        File.WriteAllBytes(QuarPath(item.Id), Encrypt(data));
        File.WriteAllText(MetaPath(item.Id), JsonSerializer.Serialize(item, new JsonSerializerOptions { WriteIndented = true }));
        try { File.SetAttributes(path, FileAttributes.Normal); File.Delete(path); }
        catch (IOException) when (true) { MoveFileEx(path, null, 0x4 /*DELAY_UNTIL_REBOOT*/); }
        return item;
    }

    public IEnumerable<QuarantineItem> List() =>
        Directory.EnumerateFiles(_dir, "*.meta.json")
            .Select(f => JsonSerializer.Deserialize<QuarantineItem>(File.ReadAllText(f))).OfType<QuarantineItem>()
            .OrderByDescending(i => i.QuarantinedAt);

    // AES-256-CBC + HMAC-SHA256 (encrypt-then-MAC), vì .NET Framework 4.8 không có AesGcm.
    // Định dạng: iv(16) | mac(32) | cipher
    private static byte[] Encrypt(byte[] data)
    {
        using var aes = System.Security.Cryptography.Aes.Create();
        aes.Key = Key; aes.GenerateIV();
        byte[] cipher;
        using (var enc = aes.CreateEncryptor()) cipher = enc.TransformFinalBlock(data, 0, data.Length);
        var mac = Mac(aes.IV, cipher);
        return aes.IV.Concat(mac).Concat(cipher).ToArray();
    }

    private static byte[] Mac(byte[] iv, byte[] cipher)
    {
        using var h = new System.Security.Cryptography.HMACSHA256(Key);
        return h.ComputeHash(iv.Concat(cipher).ToArray());
    }

    private byte[] Decrypt(string id)
    {
        var raw = File.ReadAllBytes(QuarPath(id));
        var iv = raw.Take(16).ToArray(); var mac = raw.Skip(16).Take(32).ToArray(); var cipher = raw.Skip(48).ToArray();
        if (!Mac(iv, cipher).SequenceEqual(mac)) throw new System.Security.Cryptography.CryptographicException("Quarantine file bị hỏng/sửa đổi");
        using var aes = System.Security.Cryptography.Aes.Create();
        aes.Key = Key; aes.IV = iv;
        using var dec = aes.CreateDecryptor();
        return dec.TransformFinalBlock(cipher, 0, cipher.Length);
    }

    public string Restore(string id, bool addToWhitelist = true)
    {
        var item = List().FirstOrDefault(i => i.Id == id) ?? throw new FileNotFoundException("Không có item " + id);
        var plain = Decrypt(id);
        Directory.CreateDirectory(Path.GetDirectoryName(item.OriginalPath)!);
        File.WriteAllBytes(item.OriginalPath, plain);
        try { File.SetAttributes(item.OriginalPath, (FileAttributes)item.OriginalAttributes); } catch { }
        if (addToWhitelist) _wl.AddHash(item.Sha256);
        DeletePermanently(id);
        return item.OriginalPath;
    }

    public static void ShredFile(string path)
    {
        if (!File.Exists(path)) return;
        try { File.SetAttributes(path, FileAttributes.Normal); } catch { }
        try
        {
            long len = new FileInfo(path).Length;
            if (len > 0)
            {
                var buf = new byte[Math.Min(len, 65536)];
                using var rng = RandomNumberGenerator.Create();
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Write, FileShare.None);
                // Lượt 1: ghi dữ liệu ngẫu nhiên; Lượt 2: ghi 0
                for (int pass = 0; pass < 2; pass++)
                {
                    fs.Position = 0;
                    long rem = len;
                    if (pass == 1) Array.Clear(buf, 0, buf.Length);
                    while (rem > 0)
                    {
                        int chunk = (int)Math.Min(rem, buf.Length);
                        if (pass == 0) rng.GetBytes(buf, 0, chunk);
                        fs.Write(buf, 0, chunk);
                        rem -= chunk;
                    }
                    fs.Flush(true);
                }
            }
        }
        catch { }
        File.Delete(path);
        AppLog.Info($"ShredFile: đã ghi đè 2 lượt & xóa vĩnh viễn '{path}'");
    }

    public void DeletePermanently(string id)
    {
        foreach (var f in new[] { QuarPath(id), MetaPath(id) })
            if (File.Exists(f)) ShredFile(f);
    }
}
