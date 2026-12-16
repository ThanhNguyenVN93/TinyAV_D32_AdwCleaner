using System.IO.Compression;
using System.Text.Json;
using TinyAV.Core;
using TinyAV.Core.Db;
using TinyAV.Core.Quarantine;
using TinyAV.Core.Scanners;

namespace TinyAV.UI;

public sealed class AppSettings
{
    public const string DefaultUpdateUrl = "https://github.com/ThanhNguyenVN93/TinyAV_D32_AdwCleaner/releases/download/db-latest/tinyav-db.zip";
    public bool WatcherEnabled { get; set; }
    public string UpdateUrl { get; set; } = DefaultUpdateUrl;
    public List<string> FallbackUpdateUrls { get; set; } = new();
    public string UpdateSha256 { get; set; } = "";
    public bool CloudVerify { get; set; }
    public bool AmsiFallback { get; set; } = true;
    public bool BehaviorMonitor { get; set; }
    public bool CanaryGuard { get; set; }
    public bool StartWithWindows { get; set; }
    public bool AutoUpdateDb { get; set; } = true;
    public bool AutoQuarantineCritical { get; set; }
    public bool ScheduledScanDaily { get; set; }
    public bool LowCpuMode { get; set; }
    public DateTime LastScheduledScanUtc { get; set; } = DateTime.MinValue;
    public string LastAppUpdateSha256 { get; set; } = "";
}

/// <summary>Portable: mọi dữ liệu (db/, Quarantine/, whitelist.json, settings.json) nằm cạnh exe.</summary>
public sealed class AppServices
{
    public string BaseDir { get; }
    public string DbDir => Path.Combine(BaseDir, "db");
    public WhitelistManager Whitelist { get; }
    public QuarantineManager Quarantine { get; }
    public AppSettings Settings { get; private set; }
    private string SettingsFile => Path.Combine(BaseDir, "settings.json");

    public AppServices(string? baseDir = null)
    {
        BaseDir = TinyAV.Core.AppPaths.ResolveDataDir(baseDir);
        Directory.CreateDirectory(DbDir);
        Whitelist = new WhitelistManager(Path.Combine(BaseDir, "whitelist.json"));
        Quarantine = new QuarantineManager(Path.Combine(BaseDir, "Quarantine"), Whitelist);
        Settings = LoadSettings();
        if (string.IsNullOrWhiteSpace(Settings.UpdateUrl)) Settings.UpdateUrl = AppSettings.DefaultUpdateUrl;
        Settings.FallbackUpdateUrls ??= new();
    }

    private IEnumerable<string> GetSettingsCandidates()
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var candidates = new[]
        {
            SettingsFile,
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "TinyAV", "settings.json"),
            Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "settings.json")
        };
        foreach (var c in candidates)
        {
            var full = Path.GetFullPath(c);
            if (seen.Add(full)) yield return full;
        }
    }

    private AppSettings LoadSettings()
    {
        foreach (var path in GetSettingsCandidates())
        {
            try
            {
                if (File.Exists(path))
                    return JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(path)) ?? new();
            }
            catch (Exception ex)
            {
                AppLog.Warn($"Settings load fallback ({path}): {ex.Message}");
            }
        }
        return new();
    }

    public void SaveSettings(string? reason = null)
    {
        var json = JsonSerializer.Serialize(Settings, new JsonSerializerOptions { WriteIndented = true });
        Exception? lastEx = null;
        int idx = 0;
        foreach (var path in GetSettingsCandidates())
        {
            try
            {
                var dir = Path.GetDirectoryName(path);
                if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir!);
                File.WriteAllText(path, json);
                var summary = $"Watcher={Settings.WatcherEnabled}, Behavior={Settings.BehaviorMonitor}, Canary={Settings.CanaryGuard}, Amsi={Settings.AmsiFallback}, Cloud={Settings.CloudVerify}, AutoQuar={Settings.AutoQuarantineCritical}, AutoUpd={Settings.AutoUpdateDb}, LowCpu={Settings.LowCpuMode}, Startup={Settings.StartWithWindows}, SchedScan={Settings.ScheduledScanDaily}";
                if (idx == 0)
                    AppLog.Info($"Settings saved ({reason ?? "auto"}): {summary}");
                else
                    AppLog.Warn($"Settings saved to fallback ({path}) [{reason ?? "auto"}]: {lastEx?.Message} | {summary}");
                return;
            }
            catch (Exception ex)
            {
                lastEx = ex;
            }
            idx++;
        }
        AppLog.Error("SaveSettings failed on all paths", lastEx);
    }

    public int ExportConfigZip(string zipPath)
    {
        SaveSettings();
        if (File.Exists(zipPath)) File.Delete(zipPath);
        int count = 0;
        using var zip = ZipFile.Open(zipPath, ZipArchiveMode.Create);
        foreach (var name in new[] { "settings.json", "whitelist.json" })
        {
            var p = Path.Combine(BaseDir, name);
            if (File.Exists(p)) { zip.CreateEntryFromFile(p, name); count++; }
        }
        AppLog.Info($"Config Export: đã xuất {count} file cấu hình/whitelist → {zipPath}");
        return count;
    }

    public int ImportConfigZip(string zipPath)
    {
        int count = 0;
        using (var zip = ZipFile.OpenRead(zipPath))
        {
            foreach (var e in zip.Entries)
            {
                var name = Path.GetFileName(e.FullName);
                if (name is not ("settings.json" or "whitelist.json")) continue;
                e.ExtractToFile(Path.Combine(BaseDir, name), true);
                count++;
            }
        }
        if (File.Exists(SettingsFile))
            Settings = JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(SettingsFile)) ?? new();
        if (string.IsNullOrWhiteSpace(Settings.UpdateUrl)) Settings.UpdateUrl = AppSettings.DefaultUpdateUrl;
        AppLog.Info($"Config Import: đã nhập {count} file từ {zipPath}");
        return count;
    }

    public AdwIndicators Indicators => AdwIndicators.Load(Path.Combine(DbDir, "adw_indicators.json"));

    private AmsiScanner? _amsi;
    private AmsiScanner? GetAmsi() => Settings.AmsiFallback ? (_amsi ??= new AmsiScanner(Whitelist)) : null;

    /// <summary>Tạo orchestrator mới (mở DB mới mỗi lần để nhận DB vừa cập nhật). Gọi Dispose trên db sau khi quét.</summary>
    public (ScanOrchestrator Orch, ThreatDb Db) CreateOrchestrator()
    {
        var db = new ThreatDb(Path.Combine(DbDir, "threat_hashes.sqlite"), Path.Combine(DbDir, "bloom.bin"));
        var ind = Indicators;
        var net = new TinyAV.Core.Network.NetworkGuard(DbDir);
        var orch = new ScanOrchestrator(new HashScanner(db, Whitelist), new HeuristicScanner(Whitelist),
            new PersistenceScanner(ind, Whitelist), new BrowserScanner(ind, net), Whitelist, LoadYara(), GetAmsi(), net);
        string T(string f) { var p = Path.Combine(DbDir, f); return File.Exists(p) ? File.GetLastWriteTimeUtc(p).Ticks.ToString() : "0"; }
        orch.UseCache(Path.Combine(BaseDir, "scancache.txt"), "v1|" + T("threat_hashes.sqlite") + "|" + T("rules.yar") + "|" + T("adw_indicators.json"));
        return (orch, db);
    }

    private YaraScanner? _yara; private DateTime _yaraStamp;
    private string RulesPath => Path.Combine(DbDir, "rules.yar");

    /// <summary>Nạp rules.yar (cache, tự nạp lại khi file đổi).</summary>
    public YaraScanner? LoadYara()
    {
        if (!File.Exists(RulesPath)) return _yara = null;
        var stamp = File.GetLastWriteTimeUtc(RulesPath);
        if (_yara == null || stamp != _yaraStamp) { _yara = YaraScanner.TryLoad(RulesPath, Whitelist); _yaraStamp = stamp; }
        return _yara;
    }

    public bool IsDbStale(TimeSpan maxAge)
    {
        var sq = Path.Combine(DbDir, "threat_hashes.sqlite");
        return !File.Exists(sq) || (DateTime.UtcNow - File.GetLastWriteTimeUtc(sq)) > maxAge;
    }

    public string DbVersionText()
    {
        var sq = Path.Combine(DbDir, "threat_hashes.sqlite");
        var ver = Indicators.Version;
        return File.Exists(sq) ? $"DB: {(string.IsNullOrEmpty(ver) ? "?" : ver)} — cập nhật {File.GetLastWriteTime(sq):yyyy-MM-dd HH:mm} — YARA: {(LoadYara()?.RuleCount ?? 0):N0} rule" : "Chưa có DB — bấm Update DB hoặc chạy tinyav-cli db-build";
    }
}
