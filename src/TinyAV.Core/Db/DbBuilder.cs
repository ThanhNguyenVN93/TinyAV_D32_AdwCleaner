using System.IO.Compression;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using TinyAV.Core.Scanners;
using TinyAV.Core.Yara;

namespace TinyAV.Core.Db;

public sealed class DbBuildOptions
{
    public string OutDir { get; set; } = "db";
    public string? HashUrl { get; set; }           // URL txt tuỳ chọn (mỗi dòng 1 SHA-256); mặc định dùng API MalwareBazaar
    public string BazaarSelector { get; set; } = "time"; // API get_recent: "time" (60 phút gần nhất) hoặc "100"
    public string? AuthKey { get; set; }           // abuse.ch Auth-Key (hoặc env ABUSECH_AUTH_KEY)
    public string? HashFile { get; set; }          // file txt mỗi dòng 1 SHA-256 (thay cho tải MalwareBazaar)
    public bool NoBazaar { get; set; }
    public bool BazaarFull { get; set; }           // tải MalwareBazaar Full SHA-256 dump (miễn phí, không cần Auth-Key)
    public bool ThreatFox { get; set; }            // tải ThreatFox SHA-256 export (abuse.ch)
    public int? Limit { get; set; }
    public string? ClamHsb { get; set; }           // .hsb/.hdb: sha256:size:name
    public bool Clam { get; set; }                 // tự tải main.cvd + daily.cvd (~110 MB) từ database.clamav.net
    public string? ClamCvd { get; set; }           // .cvd/.cld (tự giải nén, không cần sigtool)
    public bool Yara { get; set; }
    public string? YaraDir { get; set; }
    public string YaraUrl { get; set; } = DbBuilder.YaraUrl;
    public bool YaraExtra { get; set; }                 // thêm Yara-Rules, Elastic, ReversingLabs
    public bool YaraForge { get; set; }                 // thêm YARA-Forge Core (đã kiểm chuẩn, ít báo nhầm)
    public List<string> YaraUrls { get; } = new();      // URL zip bổ sung tuỳ chọn (--yara-url lặp lại được)
    public string? ValidateDir { get; set; }       // thư mục file sạch để loại rule báo nhầm
    public int ValidateMax { get; set; } = 3000;
    public string? IndicatorsSource { get; set; }  // file/URL JSON cùng schema adw_indicators.json, gộp thêm vào danh sách built-in
    public bool ExtChromeMalIds { get; set; }      // tải danh sách malicious extension IDs từ chrome-mal-ids
    public string? ExtUrl { get; set; }            // URL txt chứa extension ID (mỗi dòng 1 ID 32 ký tự a-p)
    public bool Zip { get; set; }
}

/// <summary>Thay thế tools/db_builder.py: MalwareBazaar/ClamAV → threat_hashes.sqlite + bloom.bin, signature-base → rules.yar.</summary>
public static class DbBuilder
{
    public const string BazaarApi = "https://mb-api.abuse.ch/api/v1/";
    public const string BazaarFullUrl = "https://bazaar.abuse.ch/export/txt/sha256/full/";
    public const string ThreatFoxSha256Url = "https://threatfox.abuse.ch/export/csv/sha256/recent/";
    public const string YaraUrl = "https://github.com/Neo23x0/signature-base/archive/refs/heads/master.zip";
    public const string YaraForgeCoreUrl = "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip";
    public const string ChromeMalIdsUrl = "https://raw.githubusercontent.com/The-Privacy-Commons-Institute/chrome-mal-ids/master/data/current-list.txt";
    private static readonly Regex ExtIdRegex = new("^[a-p]{32}$", RegexOptions.Compiled);
    public static readonly (string Name, string Url)[] ExtraYara =
    {
        ("Yara-Rules", "https://github.com/Yara-Rules/rules/archive/refs/heads/master.zip"),
        ("Elastic", "https://github.com/elastic/protections-artifacts/archive/refs/heads/main.zip"),
        ("ReversingLabs", "https://github.com/reversinglabs/reversinglabs-yara-rules/archive/refs/heads/develop.zip"),
    };
    private static readonly Regex Hex64 = new("^[0-9a-f]{64}$", RegexOptions.Compiled);

    public static byte[] Download(string url, string? authKey = null, string userAgent = "TinyAV-DBBuilder/1.0")
    {
        ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
        var req = (HttpWebRequest)WebRequest.Create(url);
        req.UserAgent = userAgent; req.Timeout = 600000; req.ReadWriteTimeout = 600000;
        if (!string.IsNullOrEmpty(authKey)) req.Headers["Auth-Key"] = authKey;
        using var resp = req.GetResponse(); using var s = resp.GetResponseStream(); using var ms = new MemoryStream();
        s.CopyTo(ms); return ms.ToArray();
    }

    /// <summary>MalwareBazaar API (abuse.ch yêu cầu Auth-Key miễn phí): POST query=get_recent.</summary>
    public static List<string> BazaarRecent(string authKey, string selector)
    {
        ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
        var body = Encoding.ASCII.GetBytes("query=get_recent&selector=" + Uri.EscapeDataString(selector));
        var req = (HttpWebRequest)WebRequest.Create(BazaarApi);
        req.Method = "POST"; req.ContentType = "application/x-www-form-urlencoded"; req.UserAgent = "TinyAV-DBBuilder/1.0";
        req.Headers["Auth-Key"] = authKey; req.Timeout = 120000;
        using (var rs = req.GetRequestStream()) rs.Write(body, 0, body.Length);
        using var resp = req.GetResponse(); using var sr = new StreamReader(resp.GetResponseStream(), Encoding.UTF8);
        using var doc = System.Text.Json.JsonDocument.Parse(sr.ReadToEnd());
        var list = new List<string>();
        if (doc.RootElement.TryGetProperty("data", out var data) && data.ValueKind == System.Text.Json.JsonValueKind.Array)
            foreach (var e in data.EnumerateArray())
                if (e.TryGetProperty("sha256_hash", out var h) && h.GetString() is string hs) list.Add(hs.ToLowerInvariant());
        return list;
    }

    public static IEnumerable<string> ParseHashes(string text)
    {
        foreach (var raw in text.Split('\n'))
        {
            var l = raw.Trim().ToLowerInvariant();
            if (l.Length == 64 && Hex64.IsMatch(l)) yield return l;
        }
    }

    /// <summary>Đọc nội dung text từ byte[] (tự giải nén nếu là gói .zip PK).</summary>
    public static string ReadTextMaybeZip(byte[] raw)
    {
        if (raw.Length >= 4 && raw[0] == (byte)'P' && raw[1] == (byte)'K')
        {
            using var ms = new MemoryStream(raw);
            using var zip = new ZipArchive(ms, ZipArchiveMode.Read);
            var sb = new StringBuilder();
            foreach (var e in zip.Entries)
            {
                if (string.IsNullOrEmpty(e.Name)) continue;
                using var sr = new StreamReader(e.Open(), Encoding.UTF8);
                sb.AppendLine(sr.ReadToEnd());
            }
            return sb.ToString();
        }
        return Encoding.UTF8.GetString(raw);
    }

    /// <summary>Parse ThreatFox CSV export để trích (sha256, malware_printable).</summary>
    public static IEnumerable<(string Sha256, string? Family)> ParseThreatFoxCsv(string csv)
    {
        foreach (var raw in csv.Split('\n'))
        {
            var line = raw.Trim();
            if (line.Length == 0 || line.StartsWith("#")) continue;
            var cols = line.Split(',');
            string? sha = null;
            string? fam = null;
            for (int i = 0; i < cols.Length; i++)
            {
                var tok = cols[i].Trim().Trim('"');
                if (sha == null && tok.Length == 64 && Hex64.IsMatch(tok.ToLowerInvariant()))
                    sha = tok.ToLowerInvariant();
                else if (i >= 4 && i <= 6 && fam == null && tok.Length > 1 && !tok.Contains("sha256") && !tok.Contains("payload") && !tok.Contains("botnet"))
                    fam = tok;
            }
            if (sha != null) yield return (sha, fam);
        }
    }

    /// <summary>ClamAV hsb/hdb: hash:size:name → {sha256 → family}. Bỏ MD5/SHA1.</summary>
    public static Dictionary<string, string> ParseClam(string text)
    {
        var d = new Dictionary<string, string>();
        foreach (var raw in text.Split('\n'))
        {
            var p = raw.Trim().Split(':');
            if (p.Length >= 3 && Hex64.IsMatch(p[0].ToLowerInvariant())) d[p[0].ToLowerInvariant()] = p[2];
        }
        return d;
    }

    public sealed class ClamData
    {
        public Dictionary<string, string> Sha256 = new();                         // sha256 → family
        public Dictionary<(string Md5, long Size), string> Md5 = new();            // (md5,size) → family
        public HashSet<string> Whitelist = new();                                  // hash (md5/sha256) trong .fp/.sfp: bỏ khỏi DB
        public void Merge(ClamData o)
        {
            foreach (var kv in o.Sha256) Sha256[kv.Key] = kv.Value;
            foreach (var kv in o.Md5) Md5[kv.Key] = kv.Value;
            foreach (var w in o.Whitelist) Whitelist.Add(w);
        }
    }

    /// <summary>Dòng ClamAV "hash:size:name": hash 64 hex = SHA-256, 32 hex = MD5 (cần size cụ thể).</summary>
    public static void ParseClamLines(string text, ClamData into, bool whitelist = false)
    {
        foreach (var raw in text.Split('\n'))
        {
            var p = raw.Trim().Split(':');
            if (p.Length < 2) continue;
            var h = p[0].ToLowerInvariant();
            if (whitelist) { if (h.Length == 32 || h.Length == 64) into.Whitelist.Add(h); continue; }
            if (p.Length < 3) continue;
            if (Hex64.IsMatch(h)) into.Sha256[h] = p[2];
            else if (h.Length == 32 && Regex.IsMatch(h, "^[0-9a-f]{32}$") && long.TryParse(p[1], out var size) && size > 0) into.Md5[(h, size)] = p[2];
        }
    }

    /// <summary>.cvd/.cld = header 512 byte + tar.gz. Chỉ đọc *.hsb/*.hdb (hash) và *.fp/*.sfp (whitelist), bỏ qua phần còn lại.</summary>
    public static ClamData ParseCvdFull(Stream cvd)
    {
        var res = new ClamData();
        cvd.Seek(512, SeekOrigin.Begin);
        using var gz = new GZipStream(cvd, CompressionMode.Decompress);
        var hdr = new byte[512];
        while (ReadFull(gz, hdr, 512) == 512)
        {
            if (hdr[0] == 0) break;
            var name = Encoding.ASCII.GetString(hdr, 0, 100).TrimEnd('\0').ToLowerInvariant();
            long size = Convert.ToInt64(Encoding.ASCII.GetString(hdr, 124, 11).Trim('\0', ' '), 8);
            long total = size + (512 - size % 512) % 512;
            bool hashes = name.EndsWith(".hsb") || name.EndsWith(".hdb"), fp = name.EndsWith(".fp") || name.EndsWith(".sfp");
            if (hashes || fp)
            {
                var data = new byte[total];
                if (ReadFull(gz, data, (int)total) != total) break;
                ParseClamLines(Encoding.UTF8.GetString(data, 0, (int)size), res, whitelist: fp);
            }
            else
            {
                var skip = new byte[81920]; long left = total;
                while (left > 0) { int r = gz.Read(skip, 0, (int)Math.Min(skip.Length, left)); if (r <= 0) break; left -= r; }
                if (left > 0) break;
            }
        }
        return res;
    }

    public static Dictionary<string, string> ParseCvd(string path)
    {
        using var fs = File.OpenRead(path);
        return ParseCvdFull(fs).Sha256;
    }

    private static int ReadFull(Stream s, byte[] buf, int count)
    {
        int n = 0; while (n < count) { int r = s.Read(buf, n, count - n); if (r <= 0) break; n += r; }
        return n;
    }

    /// <summary>Thư mục "capability" (anti-debug, hằng số crypto, packer, email) khớp phần mềm lành → bỏ, vì không phải chỉ báo mã độc.</summary>
    public static bool IsNoisyYaraPath(string fullName)
    {
        var p = "/" + fullName.Replace('\\', '/').ToLowerInvariant();
        return new[] { "/antidebug", "/crypto/", "/packers/", "/capabilities/", "/email/", "/deprecated/", "/maldocs/" }.Any(p.Contains);
    }

    /// <summary>Đọc mọi .yar/.yara trong zip hoặc thư mục → danh sách (tên file, nội dung).</summary>
    public static List<(string Name, string Text)> ReadYaraFiles(byte[]? zipBytes, string? dir)
    {
        var list = new List<(string, string)>();
        if (zipBytes != null)
        {
            using var z = new ZipArchive(new MemoryStream(zipBytes), ZipArchiveMode.Read);
            foreach (var e in z.Entries.OrderBy(e => e.FullName, StringComparer.Ordinal))
            {
                if (!(e.Name.EndsWith(".yar", StringComparison.OrdinalIgnoreCase) || e.Name.EndsWith(".yara", StringComparison.OrdinalIgnoreCase))) continue;
                if (IsNoisyYaraPath(e.FullName)) continue;
                using var r = new StreamReader(e.Open(), Encoding.UTF8);
                list.Add((e.Name, r.ReadToEnd()));
            }
        }
        else if (dir != null)
            foreach (var f in Directory.EnumerateFiles(dir, "*.*", SearchOption.AllDirectories).Where(f => f.EndsWith(".yar", StringComparison.OrdinalIgnoreCase) || f.EndsWith(".yara", StringComparison.OrdinalIgnoreCase)).OrderBy(f => f, StringComparer.Ordinal))
                list.Add((Path.GetFileName(f), File.ReadAllText(f, Encoding.UTF8)));
        return list;
    }

    /// <summary>
    /// Nạp TỪNG file riêng (một file lỗi lexer không làm mất cả nguồn), chỉ giữ rule load được, bỏ trùng tên (nguồn đầu thắng).
    /// </summary>
    public static string MergeYara(IEnumerable<(string Source, string Name, string Text)> files, Action<string>? log = null)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var sb = new StringBuilder(); var perSource = new Dictionary<string, (int Ok, int Skip, int Dup)>();
        foreach (var (src, name, text) in files)
        {
            YaraRuleSet set;
            try { set = YaraRuleSet.LoadText(text); } catch { continue; }
            var dups = new HashSet<string>(set.RuleNames.Where(n => seen.Contains(n)), StringComparer.Ordinal);
            foreach (var n in set.RuleNames) seen.Add(n);
            var ex = set.Export(dups);
            if (ex.Length > 0) sb.Append("// ---- ").Append(src).Append('/').Append(name).Append(" ----\n").Append(ex).Append("\n\n");
            perSource.TryGetValue(src, out var c);
            perSource[src] = (c.Ok + set.Loaded - dups.Count, c.Skip + set.Skipped.Count, c.Dup + dups.Count);
        }
        foreach (var kv in perSource) log?.Invoke($"  YARA {kv.Key}: {kv.Value.Ok} rule dùng được, {kv.Value.Skip} bỏ qua (không hỗ trợ), {kv.Value.Dup} trùng tên");
        return sb.ToString();
    }

    /// <summary>Rule chậm hơn mức này (ms trên mỗi MB, hoặc >1.5 s trên 1 file) bị loại: 1 rule regex tệ có thể làm quét chậm 10 lần.</summary>
    public const double MaxMsPerMb = 1000;

    /// <summary>Chạy rule trên file sạch: loại rule báo nhầm VÀ rule quá chậm. Trả về (rules, giữ, tổng, số file, số rule chậm bị loại).</summary>
    public static (string Rules, int Kept, int Total, int Checked, int Slow) ValidateRules(string rulesText, string cleanDir, int max, Action<string>? log = null)
    {
        var set = YaraRuleSet.LoadText(rulesText);
        var bad = new System.Collections.Concurrent.ConcurrentDictionary<string, string>();
        var slow = new System.Collections.Concurrent.ConcurrentDictionary<string, double>(); int n = 0;
        var files = cleanDir.Split(new[] { ';' }, StringSplitOptions.RemoveEmptyEntries).SelectMany(d => ScanOrchestrator.EnumerateFiles(d.Trim()))
            .Where(f => YaraScanner.Extensions.Contains(Path.GetExtension(f)))
            .Where(f => { try { return new FileInfo(f).Length <= YaraScanner.MaxFileBytes; } catch { return false; } })
            .Take(max).ToList();
        double freq = System.Diagnostics.Stopwatch.Frequency;
        Parallel.ForEach(files, f =>
        {
            try
            {
                var data = File.ReadAllBytes(f);
                double mb = Math.Max(data.Length / 1048576.0, 0.05);
                foreach (var m in set.Scan(data, (rule, ticks) =>
                {
                    double ms = ticks * 1000.0 / freq;
                    if (ms / mb > MaxMsPerMb || ms > 1500) slow.AddOrUpdate(rule, ms, (_, o) => Math.Max(o, ms));
                }))
                    if (bad.TryAdd(m.Rule, f)) log?.Invoke($"  FP: {m.Rule} khớp {f}");
            }
            catch { }
            Interlocked.Increment(ref n);
        });
        foreach (var kv in slow.OrderByDescending(k => k.Value).Take(10)) log?.Invoke($"  CHẬM: {kv.Key} ({kv.Value:F0} ms/file) — loại");
        var drop = new HashSet<string>(bad.Keys.Concat(slow.Keys));
        return (set.Export(drop), set.Loaded - drop.Count, set.Loaded, n, slow.Count);
    }

    public static void Build(DbBuildOptions o, Action<string> log)
    {
        var entries = new Dictionary<string, (string? Family, string Source)>();
        if (!o.NoBazaar)
        {
            var key = o.AuthKey ?? Environment.GetEnvironmentVariable("ABUSECH_AUTH_KEY");
            IEnumerable<string>? list = null;
            if (o.HashFile != null) list = ParseHashes(File.ReadAllText(o.HashFile));
            else if (o.HashUrl != null) { log("Tải " + o.HashUrl); list = ParseHashes(Encoding.UTF8.GetString(Download(o.HashUrl, key))); }
            else if (!string.IsNullOrEmpty(key)) { log("MalwareBazaar API get_recent/" + o.BazaarSelector); list = BazaarRecent(key, o.BazaarSelector); }
            else log("BỎ QUA MalwareBazaar: abuse.ch yêu cầu Auth-Key miễn phí (https://auth.abuse.ch) — dùng --auth-key hoặc biến ABUSECH_AUTH_KEY, hoặc --input/--url/--clam-*.");
            if (list != null) foreach (var h in list) entries[h] = (null, "MalwareBazaar");
        }
        if (o.BazaarFull)
        {
            log("Tải MalwareBazaar Full SHA-256 dump ...");
            try
            {
                var txt = ReadTextMaybeZip(Download(BazaarFullUrl));
                int added = 0;
                foreach (var h in ParseHashes(txt)) { if (!entries.ContainsKey(h)) { entries[h] = (null, "MalwareBazaar.Full"); added++; } }
                log($"MalwareBazaar Full: +{added:N0} SHA-256");
            }
            catch (Exception ex) when (ex is WebException or InvalidDataException) { log("  BỎ QUA MalwareBazaar Full: " + ex.Message); }
        }
        if (o.ThreatFox)
        {
            log("Tải ThreatFox SHA-256 export ...");
            try
            {
                var txt = ReadTextMaybeZip(Download(ThreatFoxSha256Url));
                int added = 0;
                foreach (var (sha, fam) in ParseThreatFoxCsv(txt))
                {
                    if (!entries.ContainsKey(sha)) { entries[sha] = (fam, "ThreatFox"); added++; }
                }
                log($"ThreatFox: +{added:N0} SHA-256");
            }
            catch (Exception ex) when (ex is WebException or InvalidDataException) { log("  BỎ QUA ThreatFox: " + ex.Message); }
        }
        var clam = new ClamData();
        if (o.ClamHsb != null) ParseClamLines(File.ReadAllText(o.ClamHsb), clam);
        if (o.ClamCvd != null)
            foreach (var cf in o.ClamCvd.Split(new[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries)) { using var fs = File.OpenRead(cf.Trim()); clam.Merge(ParseCvdFull(fs)); }
        if (o.Clam)
            foreach (var f in new[] { "main.cvd", "daily.cvd" })
            {
                log($"Tải ClamAV {f} ...");
                byte[] bytes;
                try { bytes = Download("https://database.clamav.net/" + f, null, "ClamAV/1.4.0 (OS: win32)"); }
                catch (WebException ex) when ((ex.Response as HttpWebResponse)?.StatusCode == (HttpStatusCode)429)
                { throw new InvalidOperationException("ClamAV CDN giới hạn tần suất tải (429). Đợi vài giờ/ngày rồi thử lại, hoặc tải tay main.cvd/daily.cvd và dùng --clam-cvd main.cvd,daily.cvd"); }
                using var ms = new MemoryStream(bytes);
                clam.Merge(ParseCvdFull(ms));
            }
        foreach (var kv in clam.Sha256) if (!entries.ContainsKey(kv.Key) && !clam.Whitelist.Contains(kv.Key)) entries[kv.Key] = (kv.Value, "ClamAV");
        var md5s = clam.Md5.Where(kv => !clam.Whitelist.Contains(kv.Key.Md5)).ToList();
        if (clam.Md5.Count > 0 || clam.Sha256.Count > 0) log($"ClamAV: {clam.Sha256.Count} SHA-256, {md5s.Count} MD5+size (bỏ {clam.Md5.Count - md5s.Count} mục whitelist .fp)");

        var hashes = entries.Keys.OrderBy(h => h, StringComparer.Ordinal).ToList();
        if (o.Limit is int lim) hashes = hashes.Take(lim).ToList();
        Directory.CreateDirectory(o.OutDir);
        var dbp = Path.Combine(o.OutDir, "threat_hashes.sqlite");
        if (File.Exists(dbp)) File.Delete(dbp);
        using (var db = new ThreatDb(dbp))
        {
            db.InsertMany(hashes.Select(h => (h, entries[h].Family, (string?)entries[h].Source)));
            db.InsertMd5Many(md5s.Select(kv => (kv.Key.Md5, kv.Key.Size, (string?)kv.Value, (string?)"ClamAV")));
        }
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();

        var bloom = BloomFilter.ForCapacity(hashes.Count);
        foreach (var h in hashes) bloom.Add(HexToBytes(h));
        bloom.Save(Path.Combine(o.OutDir, "bloom.bin"));

        var bloomMd5 = BloomFilter.ForCapacity(md5s.Count);
        foreach (var m in md5s) bloomMd5.Add(HexToBytes(m.Key.Md5));
        bloomMd5.Save(Path.Combine(o.OutDir, "bloom_md5.bin"));
        log($"{hashes.Count} SHA-256, {md5s.Count} MD5, bloom={(bloom.NumBits + bloomMd5.NumBits) / 8 / 1024} KB");

        var indp = Path.Combine(o.OutDir, "adw_indicators.json");
        var ind = AdwIndicators.Load(File.Exists(indp) ? indp : null);   // đã gộp built-in
        if (o.IndicatorsSource != null)
        {
            var json = o.IndicatorsSource.StartsWith("http", StringComparison.OrdinalIgnoreCase) ? Encoding.UTF8.GetString(Download(o.IndicatorsSource)) : File.ReadAllText(o.IndicatorsSource);
            var extra = System.Text.Json.JsonSerializer.Deserialize<AdwIndicators>(json) ?? new();
            void Add(List<string> to, List<string> from) { foreach (var i in from) if (!to.Contains(i, StringComparer.OrdinalIgnoreCase)) to.Add(i); }
            Add(ind.Paths, extra.Paths); Add(ind.RegistryKeys, extra.RegistryKeys); Add(ind.BrowserExtensions, extra.BrowserExtensions); Add(ind.BlockedSigners, extra.BlockedSigners); Add(ind.HijackerDomains, extra.HijackerDomains);
        }
        var extUrls = new List<string>();
        if (o.ExtChromeMalIds) extUrls.Add(ChromeMalIdsUrl);
        if (!string.IsNullOrWhiteSpace(o.ExtUrl)) extUrls.Add(o.ExtUrl!);
        if (extUrls.Count > 0)
        {
            var existingExt = new HashSet<string>(ind.BrowserExtensions, StringComparer.OrdinalIgnoreCase);
            foreach (var eu in extUrls)
            {
                log("Tải malicious extension IDs: " + eu);
                try
                {
                    var text = Encoding.UTF8.GetString(Download(eu));
                    foreach (var raw in text.Split('\n'))
                    {
                        var token = raw.Split('#', ',', ';', '\t')[0].Trim().Trim('"').ToLowerInvariant();
                        if (ExtIdRegex.IsMatch(token) && existingExt.Add(token))
                            ind.BrowserExtensions.Add(token);
                    }
                }
                catch (Exception ex) when (ex is WebException or InvalidDataException) { log($"  BỎ QUA nguồn extension {eu}: {ex.Message}"); }
            }
        }
        ind.Version = BuiltinIndicators.Version + (o.IndicatorsSource != null || extUrls.Count > 0 ? "+ext" : "");
        File.WriteAllText(indp, System.Text.Json.JsonSerializer.Serialize(ind, new System.Text.Json.JsonSerializerOptions { WriteIndented = true, Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping }), new UTF8Encoding(false));
        log($"Indicators: {ind.Paths.Count} đường dẫn, {ind.RegistryKeys.Count} khóa registry, {ind.BrowserExtensions.Count} extension, {ind.BlockedSigners.Count} signer.");
        var names = new List<string> { "threat_hashes.sqlite", "bloom.bin", "bloom_md5.bin", "adw_indicators.json" };

        if (o.Yara || o.YaraDir != null || o.YaraExtra || o.YaraForge || o.YaraUrls.Count > 0)
        {
            var files = new List<(string Source, string Name, string Text)>();
            void AddZip(string src, string url)
            {
                log("Tải " + url);
                try { foreach (var f in ReadYaraFiles(Download(url), null)) files.Add((src, f.Name, f.Text)); }
                catch (Exception ex) when (ex is WebException or InvalidDataException) { log($"  BỎ QUA nguồn {src}: {ex.Message}"); }
            }
            if (o.YaraDir != null) foreach (var f in ReadYaraFiles(null, o.YaraDir)) files.Add(("local", f.Name, f.Text));
            if (o.YaraForge) AddZip("yara-forge-core", YaraForgeCoreUrl);
            if (o.Yara) AddZip("signature-base", o.YaraUrl);
            if (o.YaraExtra) foreach (var e in ExtraYara) AddZip(e.Name, e.Url);
            for (int i = 0; i < o.YaraUrls.Count; i++) AddZip("url" + (i + 1), o.YaraUrls[i]);
            var raw = MergeYara(files, log);
            var rp = Path.Combine(o.OutDir, "rules.yar");
            if (o.ValidateDir != null)
            {
                log("Kiểm tra false-positive trên " + o.ValidateDir + " ...");
                var v = ValidateRules(raw, o.ValidateDir, o.ValidateMax, log);
                raw = v.Rules; log($"Đã kiểm tra {v.Checked} file sạch. Giữ {v.Kept}/{v.Total} rule (loại {v.Slow} rule quá chậm).");
            }
            else log($"YARA tổng: {YaraRuleSet.LoadText(raw).Loaded} rule.");
            File.WriteAllText(rp, raw, new UTF8Encoding(false));
            names.Add("rules.yar");
        }

        if (o.Zip)
        {
            var zp = Path.Combine(o.OutDir, $"tinyav_db_v{DateTime.Today:yyyyMMdd}.zip");
            if (File.Exists(zp)) File.Delete(zp);
            using (var z = ZipFile.Open(zp, ZipArchiveMode.Create))
                foreach (var n in names) z.CreateEntryFromFile(Path.Combine(o.OutDir, n), n, CompressionLevel.Optimal);
            using var fs = File.OpenRead(zp);
            log("sha256 gói: " + Compat.ToHex(Compat.Sha256(fs)).ToLowerInvariant() + "  " + zp);
        }
    }

    private static byte[] HexToBytes(string h)
    {
        var b = new byte[h.Length / 2];
        for (int i = 0; i < b.Length; i++) b[i] = Convert.ToByte(h.Substring(i * 2, 2), 16);
        return b;
    }
}
