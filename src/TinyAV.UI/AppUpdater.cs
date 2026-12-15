using System.Diagnostics;
using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;

namespace TinyAV.UI;

public static class AppUpdater
{
    public const string DefaultAppZipUrl = "https://github.com/ThanhNguyenVN93/TinyAV_D32_AdwCleaner/releases/download/app-latest/TinyAV-win-x64.zip";

    public static async Task<string?> FetchRemoteSha256Async(string zipUrl)
    {
        ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
        using var wc = new WebClient();
        wc.Headers["User-Agent"] = "TinyAV";
        var shaText = await wc.DownloadStringTaskAsync(zipUrl + ".sha256");
        var token = shaText.Trim().Split(new[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
        return token is { Length: 64 } ? token.ToLowerInvariant() : null;
    }

    /// <summary>Tải TinyAV-win-x64.zip, kiểm tra SHA-256, giải nén an toàn vào stageDir. Trả về SHA-256 thực tế của file zip.</summary>
    public static async Task<string> DownloadAndStageAsync(string zipUrl, string? expectedSha256, string stageDir)
    {
        ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
        var tmp = Path.Combine(Path.GetTempPath(), "tinyav_app_" + Guid.NewGuid().ToString("N") + ".zip");
        try
        {
            using (var wc = new WebClient())
            {
                wc.Headers["User-Agent"] = "TinyAV";
                await wc.DownloadFileTaskAsync(zipUrl, tmp);
                if (string.IsNullOrWhiteSpace(expectedSha256) && zipUrl.StartsWith("http", StringComparison.OrdinalIgnoreCase))
                {
                    try { expectedSha256 = await FetchRemoteSha256Async(zipUrl); } catch { }
                }
            }

            string got;
            using (var fs = File.OpenRead(tmp))
            using (var sha = SHA256.Create())
                got = BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "").ToLowerInvariant();

            if (!string.IsNullOrWhiteSpace(expectedSha256) &&
                !got.Equals(expectedSha256!.Trim(), StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("SHA-256 gói App không khớp — hủy cập nhật.");

            if (Directory.Exists(stageDir)) Directory.Delete(stageDir, true);
            Directory.CreateDirectory(stageDir);

            using (var zip = ZipFile.OpenRead(tmp))
            {
                foreach (var e in zip.Entries)
                {
                    if (string.IsNullOrEmpty(e.Name)) continue;
                    var name = Path.GetFileName(e.FullName); // chống zip-slip
                    e.ExtractToFile(Path.Combine(stageDir, name), true);
                }
            }

            if (!File.Exists(Path.Combine(stageDir, "TinyAV.exe")))
                throw new InvalidDataException("Gói cập nhật không chứa TinyAV.exe.");

            return got;
        }
        finally
        {
            try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
        }
    }

    public static void EnsureDirectoryWritable(string dir)
    {
        var probe = Path.Combine(dir, ".tinyav_write_test_" + Guid.NewGuid().ToString("N"));
        File.WriteAllText(probe, "ok");
        File.Delete(probe);
    }

    /// <summary>Tạo script cmd đợi process hiện tại thoát, ghi đè file mới từ stageDir vào appDir rồi khởi động lại TinyAV.exe.</summary>
    public static void LaunchSelfReplaceScript(string stageDir, string appDir, int currentPid)
    {
        EnsureDirectoryWritable(appDir);
        var scriptPath = Path.Combine(Path.GetTempPath(), "tinyav_selfupdate_" + Guid.NewGuid().ToString("N") + ".cmd");
        var cleanStage = stageDir.TrimEnd('\\');
        var cleanApp = appDir.TrimEnd('\\');
        var targetExe = Path.Combine(cleanApp, "TinyAV.exe");

        var script =
            "@echo off\r\n" +
            "setlocal\r\n" +
            "set /a tries=0\r\n" +
            ":waitloop\r\n" +
            $"tasklist /FI \"PID eq {currentPid}\" /NH 2>NUL | findstr /C:\"{currentPid}\" >NUL\r\n" +
            "if %errorlevel%==0 (\r\n" +
            "  set /a tries+=1\r\n" +
            "  if %tries% GEQ 30 goto copyfiles\r\n" +
            "  ping -n 2 127.0.0.1 >NUL\r\n" +
            "  goto waitloop\r\n" +
            ")\r\n" +
            ":copyfiles\r\n" +
            $"xcopy /Y /Q \"{cleanStage}\\*\" \"{cleanApp}\\\" >NUL\r\n" +
            $"start \"\" \"{targetExe}\" --wait\r\n" +
            $"rmdir /S /Q \"{cleanStage}\" 2>NUL\r\n" +
            "del \"%~f0\" 2>NUL\r\n";

        File.WriteAllText(scriptPath, script, System.Text.Encoding.Default);
        Process.Start(new ProcessStartInfo("cmd.exe", $"/c \"{scriptPath}\"")
        {
            CreateNoWindow = true,
            UseShellExecute = false,
            WindowStyle = ProcessWindowStyle.Hidden
        });
    }
}
