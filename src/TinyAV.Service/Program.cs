using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.ServiceProcess;
using TinyAV.Core;
using TinyAV.Core.Behavior;
using TinyAV.Core.Models;
using TinyAV.Core.Network;
using TinyAV.Core.Scanners;

namespace TinyAV.Service;

internal static class Program
{
    public static int Main(string[] args)
    {
        if (args.Contains("--console"))
        {
            using var svc = new TinyAvBackgroundService();
            svc.StartInteractive();
            Console.WriteLine("TinyAV Service đang chạy (chế độ console). Nhấn Enter để dừng...");
            Console.ReadLine();
            svc.StopInteractive();
            return 0;
        }
        ServiceBase.Run(new TinyAvBackgroundService());
        return 0;
    }
}

public sealed class TinyAvBackgroundService : ServiceBase
{
    private const string DefaultDbUrl = "https://github.com/ThanhNguyenVN93/TinyAV_D32_AdwCleaner/releases/download/db-latest/tinyav-db.zip";
    private readonly string _baseDir = AppPaths.ResolveDataDir();
    private WhitelistManager? _wl;
    private EtwBehaviorMonitor? _etw;
    private CanaryGuard? _canary;
    private Timer? _netTimer;
    private Timer? _dbTimer;

    public TinyAvBackgroundService()
    {
        ServiceName = "TinyAVService";
        CanStop = true;
    }

    public void StartInteractive() => OnStart(Array.Empty<string>());
    public void StopInteractive() => OnStop();

    protected override void OnStart(string[] args)
    {
        AppLog.Configure("service", _baseDir);
        AppLog.Info("=== TinyAV Service khởi động ===");
        _wl = new WhitelistManager(Path.Combine(_baseDir, "whitelist.json"));

        _etw = new EtwBehaviorMonitor(_wl);
        _etw.Detected += OnDetected;
        _etw.Start();
        AppLog.Info($"ETW Behavior Monitor bật (kernelTrace={_etw.UsingKernelTrace})");

        _canary = new CanaryGuard(null, _wl) { AutoSuspend = true };
        _canary.Detected += OnDetected;
        _canary.Start();
        AppLog.Info("Canary Anti-Ransomware bật");

        _netTimer = new Timer(_ => CheckNetwork(), null, TimeSpan.FromSeconds(15), TimeSpan.FromMinutes(5));
        _dbTimer = new Timer(_ => AutoUpdateDb(), null, TimeSpan.FromMinutes(2), TimeSpan.FromHours(24));
    }

    private void OnDetected(Detection d)
    {
        AppLog.Warn($"[SERVICE DETECT] [{d.Severity}] {d.Name} | {d.Target} | {d.Detail}");
    }

    private void CheckNetwork()
    {
        try
        {
            var net = new NetworkGuard(Path.Combine(_baseDir, "db"));
            foreach (var d in net.ScanActiveConnections()) OnDetected(d);
        }
        catch (Exception ex) { AppLog.Error("Service CheckNetwork", ex); }
    }

    private List<string> GetDbUrls()
    {
        var list = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void Add(string? u) { if (!string.IsNullOrWhiteSpace(u) && seen.Add(u!.Trim())) list.Add(u.Trim()); }
        try
        {
            var settingsPath = Path.Combine(_baseDir, "settings.json");
            if (File.Exists(settingsPath))
            {
                using var doc = System.Text.Json.JsonDocument.Parse(File.ReadAllText(settingsPath));
                if (doc.RootElement.TryGetProperty("UpdateUrl", out var uProp)) Add(uProp.GetString());
                if (doc.RootElement.TryGetProperty("FallbackUpdateUrls", out var fbProp) && fbProp.ValueKind == System.Text.Json.JsonValueKind.Array)
                    foreach (var item in fbProp.EnumerateArray()) Add(item.GetString());
            }
        }
        catch (Exception ex) { AppLog.Warn("Service GetDbUrls: " + ex.Message); }
        Add(DefaultDbUrl);
        return list;
    }

    private void AutoUpdateDb()
    {
        try
        {
            ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            var dbDir = Path.Combine(_baseDir, "db");
            var urls = GetDbUrls();
            Exception? lastEx = null;
            for (int i = 0; i < urls.Count; i++)
            {
                var url = urls[i];
                var id = Guid.NewGuid().ToString("N");
                var tmp = Path.Combine(Path.GetTempPath(), "tinyav_svc_db_" + id + ".zip");
                var stage = Path.Combine(Path.GetTempPath(), "tinyav_svc_stage_" + id);
                try
                {
                    using (var wc = new WebClient())
                    {
                        wc.Headers["User-Agent"] = "TinyAV-Service";
                        wc.DownloadFile(url, tmp);
                        string? expected = null;
                        try
                        {
                            var shaText = wc.DownloadString(url + ".sha256");
                            var tok = shaText.Trim().Split(new[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries).FirstOrDefault();
                            if (tok is { Length: 64 }) expected = tok;
                        }
                        catch { }
                        if (expected != null)
                        {
                            using var fs = File.OpenRead(tmp);
                            using var sha = SHA256.Create();
                            var got = BitConverter.ToString(sha.ComputeHash(fs)).Replace("-", "");
                            if (!got.Equals(expected, StringComparison.OrdinalIgnoreCase))
                                throw new InvalidDataException("SHA-256 DB không khớp.");
                        }
                    }
                    Directory.CreateDirectory(stage);
                    using (var z = ZipFile.OpenRead(tmp))
                        foreach (var e in z.Entries)
                            if (!string.IsNullOrEmpty(e.Name))
                                e.ExtractToFile(Path.Combine(stage, Path.GetFileName(e.FullName)), true);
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
                    AppLog.Info(i == 0
                        ? "Service: tự động cập nhật DB thành công."
                        : $"Service: tự động cập nhật DB thành công qua fallback [{i}] {url}.");
                    return;
                }
                catch (Exception ex)
                {
                    lastEx = ex;
                    AppLog.Warn($"Service AutoUpdateDb: {url} thất bại ({ex.Message})");
                }
                finally
                {
                    try { File.Delete(tmp); } catch { }
                    try { if (Directory.Exists(stage)) Directory.Delete(stage, true); } catch { }
                }
            }
            if (lastEx != null) AppLog.Error("Service AutoUpdateDb", lastEx);
        }
        catch (Exception ex) { AppLog.Error("Service AutoUpdateDb", ex); }
    }

    protected override void OnStop()
    {
        AppLog.Info("=== TinyAV Service dừng ===");
        _netTimer?.Dispose();
        _dbTimer?.Dispose();
        _etw?.Dispose();
        _canary?.Dispose();
    }
}
