namespace TinyAV.Core;

/// <summary>
/// Quản lý thư mục dữ liệu ẩn dùng chung trong Windows (%ProgramData%\TinyAV, fallback %LocalAppData%\TinyAV)
/// để UI, CLI và TinyAVService dùng chung DB/logs/Quarantine ngay cả khi chạy exe từ bất kỳ đâu.
/// </summary>
public static class AppPaths
{
    public static string ResolveDataDir(string? explicitBaseDir = null, string? exeDir = null)
    {
        if (!string.IsNullOrWhiteSpace(explicitBaseDir))
            return Path.GetFullPath(explicitBaseDir!);

        exeDir ??= AppDomain.CurrentDomain.BaseDirectory;
        var candidates = new[]
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "TinyAV"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "TinyAV")
        };

        foreach (var dir in candidates)
        {
            try
            {
                Directory.CreateDirectory(dir);
                var testFile = Path.Combine(dir, ".write_test");
                File.WriteAllText(testFile, "");
                File.Delete(testFile);
                TryHide(dir);
                SeedDbFromExeDir(exeDir, dir);
                return dir;
            }
            catch { }
        }
        return exeDir;
    }

    private static void TryHide(string dir)
    {
        try
        {
            var attrs = File.GetAttributes(dir);
            if (!attrs.HasFlag(FileAttributes.Hidden))
                File.SetAttributes(dir, attrs | FileAttributes.Hidden);
        }
        catch { }
    }

    private static void SeedDbFromExeDir(string exeDir, string dataDir)
    {
        try
        {
            var srcDb = Path.Combine(exeDir, "db");
            var dstDb = Path.Combine(dataDir, "db");
            var marker = Path.Combine(dstDb, "threat_hashes.sqlite");
            if (File.Exists(marker) || !Directory.Exists(srcDb)) return;

            Directory.CreateDirectory(dstDb);
            foreach (var f in Directory.GetFiles(srcDb))
                File.Copy(f, Path.Combine(dstDb, Path.GetFileName(f)), false);
        }
        catch { }
    }
}
