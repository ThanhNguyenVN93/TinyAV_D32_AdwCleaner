using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace TinyAV.Core.Cloud;

/// <summary>Kết quả tra cứu 1 hash trên dịch vụ đám mây.</summary>
public sealed class CloudVerdict
{
    public string Source { get; set; } = "";
    public bool Found { get; set; }            // dịch vụ có dữ liệu về hash này
    public int Malicious { get; set; }         // số engine báo độc hại/nghi vấn (OpenTIP: 0/1 theo zone)
    public int Total { get; set; }             // tổng số engine (OpenTIP: 0)
    public string Zone { get; set; } = "";     // OpenTIP: Red/Orange/Yellow/Green/Grey
    public List<string> Engines { get; set; } = new();
    public string? Error { get; set; }
    public DateTime Utc { get; set; } = DateTime.UtcNow;

    public bool IsMalicious => Found && Error == null && (Source == "OpenTIP" ? Zone == "Red" : Malicious >= 3);
    public bool IsClearlyClean => Found && Error == null && (Source == "OpenTIP" ? Zone == "Green" : Malicious == 0 && Total >= 20);
    public override string ToString() => Error != null ? $"{Source}: lỗi {Error}" : !Found ? $"{Source}: chưa có dữ liệu"
        : Source == "OpenTIP" ? $"{Source}: zone {Zone}" : $"{Source}: {Malicious}/{Total} engine";
}

public sealed class CloudKeys
{
    public string VirusTotal { get; set; } = "";
    public string MetaDefender { get; set; } = "";
    public string OpenTip { get; set; } = "";
    public string Provider { get; set; } = "VirusTotal";   // dịch vụ dùng để tra
    public int MaxLookupsPerScan { get; set; } = 25;
    public int DailyLimit { get; set; } = 400;             // VT free: 500/ngày

    public string KeyFor(string provider) => provider switch { "VirusTotal" => VirusTotal, "MetaDefender" => MetaDefender, "OpenTIP" => OpenTip, _ => "" };

    private static string FilePath(string dir) => Path.Combine(dir, "cloud.dat");

    /// <summary>Lưu mã hoá DPAPI (chỉ user Windows hiện tại giải mã được) — khóa API không nằm dạng plain-text trên đĩa.</summary>
    public void Save(string dir)
    {
        var json = JsonSerializer.SerializeToUtf8Bytes(this);
        File.WriteAllBytes(FilePath(dir), ProtectedData.Protect(json, null, DataProtectionScope.CurrentUser));
    }

    public static CloudKeys Load(string dir)
    {
        try
        {
            var f = FilePath(dir);
            if (!File.Exists(f)) return new();
            return JsonSerializer.Deserialize<CloudKeys>(ProtectedData.Unprotect(File.ReadAllBytes(f), null, DataProtectionScope.CurrentUser)) ?? new();
        }
        catch (Exception e) { AppLog.Warn("Không đọc được cloud.dat: " + e.Message); return new(); }
    }
}

public interface ICloudProvider
{
    string Name { get; }
    Task<CloudVerdict> LookupAsync(string sha256, CancellationToken ct);
    TimeSpan MinInterval { get; }
}

/// <summary>Chỉ tra theo hash (GET). Không bao giờ upload file. Endpoint tham khảo từ dự án File-Scan-Tool của bạn.</summary>
public abstract class HttpProviderBase : ICloudProvider
{
    protected readonly string Key;
    protected HttpProviderBase(string key) { Key = key; }
    public abstract string Name { get; }
    public abstract TimeSpan MinInterval { get; }
    protected abstract string BaseUrl { get; }
    protected abstract string KeyHeader { get; }
    protected abstract string Path(string sha256);
    protected abstract CloudVerdict Parse(JsonElement root, string sha256);

    public async Task<CloudVerdict> LookupAsync(string sha256, CancellationToken ct)
    {
        ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
        var v = new CloudVerdict { Source = Name };
        try
        {
            using var http = new HttpClient { BaseAddress = new Uri(BaseUrl), Timeout = TimeSpan.FromSeconds(30) };
            http.DefaultRequestHeaders.Add(KeyHeader, Key);
            http.DefaultRequestHeaders.UserAgent.ParseAdd("TinyAV/1.0");
            using var resp = await http.GetAsync(Path(sha256), ct).ConfigureAwait(false);
            if (resp.StatusCode == HttpStatusCode.NotFound) return v;   // Found=false
            if (resp.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden) { v.Error = "API key sai hoặc không đủ quyền"; return v; }
            if ((int)resp.StatusCode == 429) { v.Error = "hết quota/rate limit"; return v; }
            if (!resp.IsSuccessStatusCode) { v.Error = "HTTP " + (int)resp.StatusCode; return v; }
            using var doc = JsonDocument.Parse(await resp.Content.ReadAsStringAsync().ConfigureAwait(false));
            return Parse(doc.RootElement, sha256);
        }
        catch (OperationCanceledException) { throw; }
        catch (Exception e) { v.Error = e.Message; return v; }
    }

    protected static int Int(JsonElement e, string name) => e.TryGetProperty(name, out var p) && p.ValueKind == JsonValueKind.Number ? p.GetInt32() : 0;
    protected static bool TryGet(JsonElement e, string name, out JsonElement r)
    {
        if (e.ValueKind == JsonValueKind.Object && e.TryGetProperty(name, out r)) return true;
        r = default; return false;
    }
}

public sealed class VirusTotalProvider : HttpProviderBase
{
    public VirusTotalProvider(string key) : base(key) { }
    public override string Name => "VirusTotal";
    public override TimeSpan MinInterval => TimeSpan.FromSeconds(16);   // free: 4 req/phút
    protected override string BaseUrl => "https://www.virustotal.com/api/v3/";
    protected override string KeyHeader => "x-apikey";
    protected override string Path(string sha256) => "files/" + sha256;

    protected override CloudVerdict Parse(JsonElement root, string sha256)
    {
        var v = new CloudVerdict { Source = Name };
        if (!TryGet(root, "data", out var data) || !TryGet(data, "attributes", out var at)) { v.Error = "định dạng phản hồi lạ"; return v; }
        v.Found = true;
        if (TryGet(at, "last_analysis_stats", out var st))
        {
            v.Malicious = Int(st, "malicious") + Int(st, "suspicious");
            foreach (var p in st.EnumerateObject()) if (p.Value.ValueKind == JsonValueKind.Number) v.Total += p.Value.GetInt32();
            v.Total -= Int(st, "type-unsupported");
        }
        if (TryGet(at, "last_analysis_results", out var res))
            foreach (var p in res.EnumerateObject())
                if (p.Value.TryGetProperty("category", out var c) && (c.GetString() is "malicious" or "suspicious") && v.Engines.Count < 6)
                    v.Engines.Add(p.Name + ":" + (p.Value.TryGetProperty("result", out var r) ? r.GetString() : ""));
        return v;
    }
}

public sealed class MetaDefenderProvider : HttpProviderBase
{
    public MetaDefenderProvider(string key) : base(key) { }
    public override string Name => "MetaDefender";
    public override TimeSpan MinInterval => TimeSpan.FromSeconds(2);
    protected override string BaseUrl => "https://api.metadefender.com/v4/";
    protected override string KeyHeader => "apikey";
    protected override string Path(string sha256) => "hash/" + sha256;

    protected override CloudVerdict Parse(JsonElement root, string sha256)
    {
        var v = new CloudVerdict { Source = Name };
        if (!TryGet(root, "scan_results", out var sr)) { v.Error = "thiếu scan_results"; return v; }
        v.Found = true; v.Malicious = Int(sr, "total_detected_avs"); v.Total = Int(sr, "total_avs");
        if (TryGet(sr, "scan_details", out var det))
            foreach (var p in det.EnumerateObject())
                if (p.Value.TryGetProperty("threat_found", out var t) && !string.IsNullOrEmpty(t.GetString()) && v.Engines.Count < 6) v.Engines.Add(p.Name + ":" + t.GetString());
        return v;
    }
}

public sealed class OpenTipProvider : HttpProviderBase
{
    public OpenTipProvider(string key) : base(key) { }
    public override string Name => "OpenTIP";
    public override TimeSpan MinInterval => TimeSpan.FromSeconds(2);
    protected override string BaseUrl => "https://opentip.kaspersky.com/api/v1/";
    protected override string KeyHeader => "x-api-key";
    protected override string Path(string sha256) => "search/hash?request=" + sha256;

    protected override CloudVerdict Parse(JsonElement root, string sha256)
    {
        var v = new CloudVerdict { Source = Name };
        v.Zone = root.TryGetProperty("Zone", out var z) ? z.GetString() ?? "" : "";
        v.Found = v.Zone.Length > 0 && v.Zone != "Grey";
        v.Malicious = v.Zone is "Red" or "Orange" or "Yellow" ? 1 : 0;
        if (TryGet(root, "DetectionsInfo", out var d) && d.ValueKind == JsonValueKind.Array)
            foreach (var x in d.EnumerateArray())
                if (x.TryGetProperty("DetectionName", out var n) && v.Engines.Count < 6) v.Engines.Add(n.GetString() ?? "");
        return v;
    }
}
