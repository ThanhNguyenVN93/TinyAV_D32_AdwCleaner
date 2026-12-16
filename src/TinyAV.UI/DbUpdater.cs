using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;

namespace TinyAV.UI;

public static class DbUpdater
{
    /// <summary>Tải 1 gói zip DB, verify SHA-256 (tự thử tải .sha256 nếu trống), giải nén an toàn vào dbDir. Hỗ trợ URL fallback khi URL chính lỗi.</summary>
    public static async Task UpdateAsync(string url, string? expectedSha256, string dbDir, IEnumerable<string>? fallbackUrls = null)
    {
        var candidates = BuildCandidateUrls(url, fallbackUrls);
        if (candidates.Count == 0)
            throw new ArgumentException("Không có URL cập nhật DB hợp lệ.", nameof(url));

        Exception? lastEx = null;
        for (int i = 0; i < candidates.Count; i++)
        {
            var candidate = candidates[i];
            try
            {
                await DownloadAndExtractAsync(candidate, expectedSha256, dbDir);
                if (i > 0)
                    TinyAV.Core.AppLog.Info($"DB Update: tải thành công từ fallback [{i}] {candidate}");
                return;
            }
            catch (Exception ex)
            {
                lastEx = ex;
                TinyAV.Core.AppLog.Warn($"DB Update: {candidate} thất bại ({ex.Message})");
            }
        }
        throw lastEx ?? new InvalidOperationException("Cập nhật DB thất bại trên tất cả URL.");
    }

    public static List<string> BuildCandidateUrls(string? primaryUrl, IEnumerable<string>? fallbackUrls = null)
    {
        var list = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void AddIfValid(string? u)
        {
            if (string.IsNullOrWhiteSpace(u)) return;
            var trimmed = u!.Trim();
            if (seen.Add(trimmed)) list.Add(trimmed);
        }
        AddIfValid(primaryUrl);
        if (fallbackUrls != null)
            foreach (var fb in fallbackUrls) AddIfValid(fb);
        AddIfValid(AppSettings.DefaultUpdateUrl);
        return list;
    }

    private static async Task DownloadAndExtractAsync(string url, string? expectedSha256, string dbDir)
    {
        ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
        var id = Guid.NewGuid().ToString("N");
        var tmp = Path.Combine(Path.GetTempPath(), "tinyav_db_" + id + ".zip");
        var stage = Path.Combine(Path.GetTempPath(), "tinyav_db_stage_" + id);
        try
        {
            using (var wc = new WebClient())
            {
                wc.Headers["User-Agent"] = "TinyAV";
                await wc.DownloadFileTaskAsync(url, tmp);
                if (string.IsNullOrWhiteSpace(expectedSha256) && url.StartsWith("http", StringComparison.OrdinalIgnoreCase))
                {
                    try
                    {
                        var shaText = await wc.DownloadStringTaskAsync(url + ".sha256");
                        var token = shaText.Trim().Split(new[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
                        if (token is { Length: 64 }) expectedSha256 = token;
                    }
                    catch { }
                }
            }
            if (!string.IsNullOrWhiteSpace(expectedSha256))
            {
                using var fs = File.OpenRead(tmp); using var sha = SHA256.Create();
                var got = BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "");
                if (!got.Equals(expectedSha256!.Trim(), StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("SHA-256 gói DB không khớp — hủy cập nhật.");
            }
            Directory.CreateDirectory(stage);
            using (var zip = ZipFile.OpenRead(tmp))
            {
                foreach (var e in zip.Entries)
                {
                    if (string.IsNullOrEmpty(e.Name)) continue;
                    var name = Path.GetFileName(e.FullName); // chống zip-slip
                    e.ExtractToFile(Path.Combine(stage, name), true);
                }
            }
            Directory.CreateDirectory(dbDir);
            Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
            GC.Collect();
            GC.WaitForPendingFinalizers();
            foreach (var f in Directory.GetFiles(stage))
            {
                var dest = Path.Combine(dbDir, Path.GetFileName(f));
                if (File.Exists(dest)) File.Delete(dest);
                File.Move(f, dest);
            }
        }
        finally
        {
            try { File.Delete(tmp); } catch { }
            try { if (Directory.Exists(stage)) Directory.Delete(stage, true); } catch { }
        }
    }
}
