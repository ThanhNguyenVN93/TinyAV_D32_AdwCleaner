using System.Text.Json;
using TinyAV.Core.Models;
using TinyAV.Core.Scanners;

namespace TinyAV.Core.Cloud;

/// <summary>
/// Xác minh lần hai trên đám mây cho các phát hiện MƠ HỒ (heuristic/process, mức Suspicious–Warning).
/// - Chỉ gửi SHA-256 (không upload file). Hash/YARA/Persistence-critical KHÔNG bị đụng tới.
/// - Cloud báo độc (≥3 engine, hoặc OpenTIP Red) → nâng lên Critical. Cloud sạch rõ ràng (0 engine/≥20, hoặc Green) → bỏ báo nhầm.
/// - Chưa có dữ liệu / lỗi → giữ nguyên, ghi chú vào Detail. Cache 7 ngày + giới hạn lượt/ngày để tiết kiệm quota.
/// </summary>
public sealed class CloudVerifier
{
    private readonly CloudKeys _keys; private readonly string _cachePath; private readonly ICloudProvider? _provider;
    private readonly Dictionary<string, CloudVerdict> _cache = new(StringComparer.OrdinalIgnoreCase);
    private readonly Func<DateTime> _clock;
    private DateTime _lastCall = DateTime.MinValue;
    private int _today; private string _todayKey = "";
    public int LookupsThisRun { get; private set; }
    public bool Enabled => _provider != null;
    public string ProviderName => _provider?.Name ?? "";

    public CloudVerifier(CloudKeys keys, string dir, ICloudProvider? providerOverride = null, Func<DateTime>? clock = null)
    {
        _keys = keys; _cachePath = Path.Combine(dir, "cloudcache.json"); _clock = clock ?? (() => DateTime.UtcNow);
        var key = keys.KeyFor(keys.Provider);
        _provider = providerOverride ?? (string.IsNullOrWhiteSpace(key) ? null : keys.Provider switch
        {
            "VirusTotal" => new VirusTotalProvider(key), "MetaDefender" => new MetaDefenderProvider(key), "OpenTIP" => new OpenTipProvider(key), _ => null
        });
        LoadCache();
    }

    private sealed class CacheFile { public string Day { get; set; } = ""; public int Count { get; set; } public Dictionary<string, CloudVerdict> Items { get; set; } = new(); }

    private void LoadCache()
    {
        try
        {
            if (!File.Exists(_cachePath)) return;
            var c = JsonSerializer.Deserialize<CacheFile>(File.ReadAllText(_cachePath));
            if (c == null) return;
            foreach (var kv in c.Items) if ((_clock() - kv.Value.Utc).TotalDays < 7 && kv.Value.Error == null) _cache[kv.Key] = kv.Value;
            _todayKey = c.Day; _today = c.Count;
        }
        catch { }
    }

    private void SaveCache()
    {
        try { File.WriteAllText(_cachePath, JsonSerializer.Serialize(new CacheFile { Day = _todayKey, Count = _today, Items = _cache })); } catch { }
    }

    private bool BudgetLeft()
    {
        var day = _clock().ToString("yyyyMMdd");
        if (day != _todayKey) { _todayKey = day; _today = 0; }
        return _today < _keys.DailyLimit;
    }

    /// <summary>Tra 1 hash (dùng cache; tôn trọng rate limit + hạn mức ngày).</summary>
    public CloudVerdict? Lookup(string sha256, CancellationToken ct = default)
    {
        if (_provider == null) return null;
        sha256 = sha256.ToLowerInvariant();
        if (_cache.TryGetValue(sha256, out var hit)) return hit;
        if (!BudgetLeft() || LookupsThisRun >= _keys.MaxLookupsPerScan) return null;
        var wait = _provider.MinInterval - (_clock() - _lastCall);
        if (wait > TimeSpan.Zero) Task.Delay(wait, ct).GetAwaiter().GetResult();
        _lastCall = _clock(); LookupsThisRun++; _today++;
        var v = Task.Run(() => _provider.LookupAsync(sha256, ct), ct).GetAwaiter().GetResult();
        AppLog.Info($"Cloud {sha256.Substring(0, 12)}… → {v}");
        if (v.Error == null) _cache[sha256] = v;
        SaveCache();
        return v;
    }

    private static bool Refinable(Detection d) =>
        d.Severity <= Severity.Warning && d.Kind is DetectionKind.Heuristic or DetectionKind.Process && File.Exists(d.Target);

    /// <summary>Áp dụng xác minh lên danh sách phát hiện. Trả về danh sách mới.</summary>
    public List<Detection> Refine(IEnumerable<Detection> found, Action<string>? log = null, CancellationToken ct = default)
    {
        var res = new List<Detection>();
        foreach (var d in found)
        {
            if (!Enabled || !Refinable(d)) { res.Add(d); continue; }
            string hex;
            try { hex = d.Sha256 ?? BitConverter.ToString(HashScanner.ComputeBoth(d.Target).Sha256).Replace("-", "").ToLowerInvariant(); }
            catch { res.Add(d); continue; }
            var v = Lookup(hex, ct);
            if (v == null) { res.Add(d); continue; }
            if (v.IsMalicious)
            {
                log?.Invoke($"Cloud xác nhận độc hại: {d.Target} ({v})");
                res.Add(new Detection(DetectionKind.Hash, Severity.Critical, "Cloud.Malicious", d.Target, $"{v}; {string.Join(", ", v.Engines)}", hex));
            }
            else if (v.IsClearlyClean)
            {
                log?.Invoke($"Cloud cho là sạch, bỏ cảnh báo: {d.Name} {d.Target} ({v})");
                AppLog.Info($"Cloud bỏ báo nhầm {d.Name} {d.Target} ({v})");
            }
            else res.Add(d with { Detail = (d.Detail ?? "") + $" | cloud: {v}" });
        }
        return res;
    }
}
