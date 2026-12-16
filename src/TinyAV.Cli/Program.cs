using TinyAV.Core.Db;
using TinyAV.Core.Models;
using TinyAV.Core.Quarantine;
using TinyAV.Core.Repair;
using TinyAV.Core.Scanners;

namespace TinyAV.Cli;

public static class CliApp
{
    public static int Main(string[] args) => Run(args);

    public static int Run(string[] args)
    {
        // Portable: mọi dữ liệu nằm cạnh exe (db/, Quarantine/, whitelist.json)
        Console.OutputEncoding = System.Text.Encoding.UTF8;
        var exeDir = AppContext.BaseDirectory;
        var baseDir = TinyAV.Core.AppPaths.ResolveDataDir(null, exeDir);
        TinyAV.Core.AppLog.Configure("cli", baseDir);
        var dbDir = Path.Combine(baseDir, "db");
        var wl = new WhitelistManager(Path.Combine(baseDir, "whitelist.json"));
        var qm = new QuarantineManager(Path.Combine(baseDir, "Quarantine"), wl);

static string CacheStamp(string dir)
{
    string T(string f) { var p = Path.Combine(dir, f); return File.Exists(p) ? File.GetLastWriteTimeUtc(p).Ticks.ToString() : "0"; }
    return "v1|" + T("threat_hashes.sqlite") + "|" + T("rules.yar") + "|" + T("adw_indicators.json");
}

static void Usage() => Console.WriteLine("""
TinyAV CLI (tinyav-cli.exe)
  tinyav-cli scan quick                 Quét nhanh: persistence + browser + hot folders + USB
  tinyav-cli scan <path> [--clean]      Quét thư mục/file (--clean: cách ly mọi phát hiện)
  tinyav-cli quarantine list|restore <id>|delete <id>
  tinyav-cli exclude <pattern>          Thêm path exclusion (vd: D:\code\**)
  tinyav-cli repair usb <drive>         Hiện file ẩn, cách ly autorun.inf
  tinyav-cli repair unlock|folder|winlogon|hosts|proxy|policies|restorepoint
  tinyav-cli db-build [--out db] [--yara] [--yara-forge] [--yara-extra] [--yara-url zip]... [--yara-dir D] [--validate-dir D] [--zip] [--input hashes.txt] [--no-bazaar]
                      [--limit N] [--auth-key K] [--url txt] [--indicators file|url] [--ext-chrome-mal-ids] [--ext-url txt] [--selector time|100] [--clam] [--clam-hsb F] [--clam-cvd a.cvd,b.cvd]   Tạo DB (thay db_builder.py)
  tinyav-cli cloud key <vt|md|otip> <API key> | provider <vt|md|otip> | lookup <sha256|file> | status
  tinyav-cli net update|block|unblock|scan   Cập nhật feed C2/phishing, chặn Firewall, quét kết nối
  tinyav-cli service install|uninstall|start|stop|status   Quản lý dịch vụ nền tinyav-svc.exe
  tinyav-cli scan ... [--cloud] [--no-amsi] [--report out.html]   Xác minh cloud / tắt AMSI / xuất báo cáo HTML
  tinyav-cli yara-check <rules.yar>      Đếm rule load được / bị bỏ qua
  tinyav-cli yara-validate <rules.yar> <cleanDir> <out.yar> [--max N]  Loại rule báo nhầm trên thư mục sạch
  tinyav-cli test-eicar <dir>           Tạo file EICAR + đăng ký hash vào DB test
Tùy chọn: --db <thư mục db>   --no-cache (bỏ qua cache file sạch)
""");

if (args.Length == 0) { Usage(); return 0; }
int di = Array.IndexOf(args, "--db");
if (di >= 0 && di + 1 < args.Length) dbDir = args[di + 1];
bool clean = args.Contains("--clean");
var pos = args.Where((a, i) => !a.StartsWith("--") && !(di >= 0 && i == di + 1)).ToArray();

ThreatDb OpenDb()
{
    Directory.CreateDirectory(dbDir);
    return new ThreatDb(Path.Combine(dbDir, "threat_hashes.sqlite"), Path.Combine(dbDir, "bloom.bin"));
}

switch (pos[0])
{
    case "scan":
    {
        using var db = OpenDb();
        using var amsi = args.Contains("--no-amsi") ? null : new AmsiScanner(wl);
        var ind = AdwIndicators.Load(Path.Combine(dbDir, "adw_indicators.json"));
        var net = new TinyAV.Core.Network.NetworkGuard(dbDir);
        var orch = new ScanOrchestrator(new HashScanner(db, wl), new HeuristicScanner(wl), new PersistenceScanner(ind, wl), new BrowserScanner(ind, net), wl, YaraScanner.TryLoad(Path.Combine(dbDir, "rules.yar"), wl), amsi, net);
        orch.Progress += s => Console.Error.WriteLine($"[*] {s}");
        if (!args.Contains("--no-cache")) orch.UseCache(Path.Combine(baseDir, "scancache.txt"), CacheStamp(dbDir));
        var sw = System.Diagnostics.Stopwatch.StartNew();
        bool quick = pos.Length < 2 || pos[1] == "quick";
        var targets = quick ? ScanOrchestrator.QuickTargets() : new List<ScanTarget> { new ScanTarget(pos[1]) };
        TinyAV.Core.AppLog.Info("CLI scan " + (quick ? "quick" : pos[1]));
        var found = orch.ScanPaths(targets, quick, quick);
        if (args.Contains("--cloud"))
        {
            var cv = new TinyAV.Core.Cloud.CloudVerifier(TinyAV.Core.Cloud.CloudKeys.Load(baseDir), baseDir);
            if (!cv.Enabled) Console.Error.WriteLine("[cloud] Chưa có API key — chạy: tinyav-cli cloud key vt <KEY>");
            else { Console.Error.WriteLine($"[cloud] Xác minh bằng {cv.ProviderName} (chỉ gửi SHA-256)..."); found = cv.Refine(found, m => Console.Error.WriteLine("[cloud] " + m)); }
        }
        TinyAV.Core.AppLog.Detections(found); TinyAV.Core.AppLog.Info($"CLI scan xong: {orch.FilesChecked} file, {found.Count} phát hiện");
        foreach (var d in found)
            Console.WriteLine($"[{d.Severity,-10}] {d.Name,-34} {d.Target}{(d.Detail != null ? "  | " + d.Detail : "")}");
        Console.WriteLine($"\nĐã kiểm tra {orch.FilesChecked} file trong {sw.Elapsed.TotalSeconds:F1}s — {found.Count} phát hiện.");
        int ri = Array.IndexOf(args, "--report");
        if (ri >= 0 && ri + 1 < args.Length)
        {
            TinyAV.Core.Reporting.ReportExporter.ExportHtml(args[ri + 1], quick ? "Quick Scan" : pos[1], orch.FilesChecked, sw.Elapsed, found);
            Console.WriteLine("Đã xuất báo cáo HTML: " + args[ri + 1]);
        }
        if (clean)
            foreach (var d in found.Where(x => !Remediator.CanHandle(x) && File.Exists(x.Target) && x.Kind is DetectionKind.Hash or DetectionKind.Heuristic or DetectionKind.Usb or DetectionKind.Yara or DetectionKind.Amsi))
            {
                try { var it = qm.Quarantine(d.Target, d.Name); Console.WriteLine($"  -> cách ly {d.Target} (id {it.Id})"); }
                catch (Exception e) { Console.WriteLine($"  !! {d.Target}: {e.Message}"); }
            }
        if (clean)
        {
            var rem = new Remediator(qm.RegBackupDir);
            foreach (var d in found.Where(Remediator.CanHandle)) { var rr = rem.Fix(d); Console.WriteLine($"  -> {d.Name}: {rr.Message}"); }
        }
        else if (found.Count > 0) Console.WriteLine("Không tự xóa. Thêm --clean để cách ly (có thể Restore).");
        return found.Any(d => d.Severity == Severity.Critical) ? 2 : found.Count > 0 ? 1 : 0;
    }
    case "quarantine" when pos.Length >= 2:
        switch (pos[1])
        {
            case "list": foreach (var i in qm.List()) Console.WriteLine($"{i.Id}  {i.QuarantinedAt:u}  {i.DetectionName}  {i.OriginalPath}"); break;
            case "restore": Console.WriteLine("Đã khôi phục: " + qm.Restore(pos[2])); break;
            case "delete": qm.DeletePermanently(pos[2]); Console.WriteLine("Đã xóa vĩnh viễn."); break;
        }
        return 0;
    case "db-build":
    {
        string? Opt(string n) { int i = Array.IndexOf(args, n); return i >= 0 && i + 1 < args.Length ? args[i + 1] : null; }
        var o = new DbBuildOptions
        {
            OutDir = Opt("--out") ?? "db", HashFile = Opt("--input"), HashUrl = Opt("--url"), IndicatorsSource = Opt("--indicators"),  AuthKey = Opt("--auth-key"), NoBazaar = args.Contains("--no-bazaar"),
            ClamHsb = Opt("--clam-hsb"), Clam = args.Contains("--clam"), ClamCvd = Opt("--clam-cvd"), Yara = args.Contains("--yara"), YaraDir = Opt("--yara-dir"),
            ValidateDir = Opt("--validate-dir"), Zip = args.Contains("--zip")
        };
        o.YaraExtra = args.Contains("--yara-extra");
        o.YaraForge = args.Contains("--yara-forge");
        o.BazaarFull = args.Contains("--bazaar-full");
        o.ThreatFox = args.Contains("--threatfox");
        o.ExtChromeMalIds = args.Contains("--ext-chrome-mal-ids");
        o.ExtUrl = Opt("--ext-url");
        for (int i = 0; i + 1 < args.Length; i++) if (args[i] == "--yara-url") o.YaraUrls.Add(args[i + 1]);
        if (Opt("--selector") is string sel) o.BazaarSelector = sel;
        if (int.TryParse(Opt("--limit"), out var lim)) o.Limit = lim;
        if (int.TryParse(Opt("--max"), out var mx)) o.ValidateMax = mx;
        try { DbBuilder.Build(o, Console.WriteLine); }
        catch (Exception ex) when (ex is InvalidOperationException or System.Net.WebException) { Console.Error.WriteLine("LỖI: " + ex.Message); TinyAV.Core.AppLog.Error("db-build", ex); return 1; }
        return 0;
    }
    case "cloud" when pos.Length >= 2:
    {
        var keys = TinyAV.Core.Cloud.CloudKeys.Load(baseDir);
        string Name(string a) => a.ToLowerInvariant() switch { "vt" or "virustotal" => "VirusTotal", "md" or "metadefender" => "MetaDefender", "otip" or "opentip" => "OpenTIP", _ => "" };
        switch (pos[1])
        {
            case "key" when pos.Length >= 4 && Name(pos[2]) != "":
                switch (Name(pos[2])) { case "VirusTotal": keys.VirusTotal = pos[3]; break; case "MetaDefender": keys.MetaDefender = pos[3]; break; default: keys.OpenTip = pos[3]; break; }
                if (string.IsNullOrEmpty(keys.KeyFor(keys.Provider))) keys.Provider = Name(pos[2]);
                keys.Save(baseDir); Console.WriteLine($"Đã lưu key {Name(pos[2])} (mã hoá DPAPI, cloud.dat). Dịch vụ đang dùng: {keys.Provider}"); return 0;
            case "provider" when pos.Length >= 3 && Name(pos[2]) != "":
                keys.Provider = Name(pos[2]); keys.Save(baseDir); Console.WriteLine("Dịch vụ cloud: " + keys.Provider); return 0;
            case "lookup" when pos.Length >= 3:
            {
                var cv = new TinyAV.Core.Cloud.CloudVerifier(keys, baseDir);
                if (!cv.Enabled) { Console.Error.WriteLine($"Chưa có API key cho {keys.Provider}."); return 1; }
                var h = File.Exists(pos[2]) ? BitConverter.ToString(HashScanner.ComputeBoth(pos[2]).Sha256).Replace("-", "").ToLowerInvariant() : pos[2].ToLowerInvariant();
                var v = cv.Lookup(h);
                Console.WriteLine(h + "\n" + (v == null ? "Không tra được (hết hạn mức?)" : v + (v.Engines.Count > 0 ? "\n  " + string.Join("\n  ", v.Engines) : "")));
                return v?.Error == null ? 0 : 1;
            }
            case "status":
                Console.WriteLine($"Dịch vụ: {keys.Provider}; key VT={(keys.VirusTotal != "" ? "có" : "chưa")}, MetaDefender={(keys.MetaDefender != "" ? "có" : "chưa")}, OpenTIP={(keys.OpenTip != "" ? "có" : "chưa")}; tối đa {keys.MaxLookupsPerScan} lượt/lần quét, {keys.DailyLimit}/ngày"); return 0;
        }
        Usage(); return 1;
    }
    case "yara-check" when pos.Length >= 2:
    {
        var set = TinyAV.Core.Yara.YaraRuleSet.LoadFile(pos[1]);
        Console.WriteLine($"Load được {set.Loaded} rule, bỏ qua {set.Skipped.Count}.");
        foreach (var g in set.Skipped.Select(x => x.Substring(x.IndexOf(':') + 1).Trim()).GroupBy(x => x).OrderByDescending(g => g.Count()).Take(8))
            Console.WriteLine($"   {g.Count(),5} × {g.Key}");
        return 0;
    }
    case "yara-profile" when pos.Length >= 3:
    {
        var set = TinyAV.Core.Yara.YaraRuleSet.LoadFile(pos[1]);
        var times = new Dictionary<string, long>(); var data = File.ReadAllBytes(pos[2]);
        var sw0 = System.Diagnostics.Stopwatch.StartNew();
        set.Scan(data, (n, t) => times[n] = t);
        Console.WriteLine($"Tổng {sw0.ElapsedMilliseconds} ms, {data.Length / 1024} KB, {set.Loaded} rule");
        foreach (var kv in times.OrderByDescending(k => k.Value).Take(8)) Console.WriteLine($"  {kv.Value * 1000.0 / System.Diagnostics.Stopwatch.Frequency,8:F1} ms  {kv.Key}");
        return 0;
    }
    case "yara-validate" when pos.Length >= 4:
    {
        int max = 3000; int mi = Array.IndexOf(args, "--max"); if (mi >= 0 && mi + 1 < args.Length) int.TryParse(args[mi + 1], out max);
        var v = DbBuilder.ValidateRules(File.ReadAllText(pos[1]), pos[2], max, Console.WriteLine);
        File.WriteAllText(pos[3], v.Rules);
        Console.WriteLine($"Đã kiểm tra {v.Checked} file sạch. Giữ {v.Kept}/{v.Total} rule (loại {v.Slow} rule quá chậm) -> {pos[3]}");
        return 0;
    }
    case "exclude" when pos.Length >= 2:
        wl.AddPath(pos[1]); Console.WriteLine("Đã thêm exclusion: " + pos[1]); return 0;
    case "repair" when pos.Length >= 2:
    {
        var rep = new SystemRepair(Path.Combine(qm.RegBackupDir));
        Directory.CreateDirectory(qm.RegBackupDir);
        if (pos[1] == "usb" && pos.Length >= 3)
        {
            var r = UsbRepair.Repair(pos[2]);
            Console.WriteLine($"Đã hiện {r.Unhidden} mục, cách ly {r.AutorunBackedUp} autorun.inf, {r.Errors.Count} lỗi.");
            return 0;
        }
        var res = pos[1] switch
        {
            "unlock" => rep.UnlockTools(), "folder" => rep.RestoreFolderOptions(), "winlogon" => rep.FixWinlogon(),
            "hosts" => rep.ResetHosts(), "proxy" => rep.ResetProxy(), "policies" => rep.RemoveBrowserPolicies(),
            "restorepoint" => rep.CreateRestorePoint(),
            _ => null
        };
        if (res == null) { Usage(); return 1; }
        Console.WriteLine($"{res.Action}: {(res.Success ? "OK" : "LỖI - " + res.Message)}");
        return res.Success ? 0 : 1;
    }
    case "net" when pos.Length >= 2:
    {
        var ng = new TinyAV.Core.Network.NetworkGuard(dbDir);
        switch (pos[1])
        {
            case "update": var (ips, doms) = ng.UpdateFeeds(); Console.WriteLine($"Đã tải {ips:N0} IP C2, {doms:N0} domain độc hại."); return 0;
            case "block": var (ok, msg) = ng.ApplyFirewallBlock(); Console.WriteLine(msg); return ok ? 0 : 1;
            case "unblock": TinyAV.Core.Network.NetworkGuard.RemoveFirewallBlock(); Console.WriteLine("Đã gỡ các rule TinyAV-Block-C2."); return 0;
            case "scan":
                var hits = ng.ScanActiveConnections().ToList();
                foreach (var d in hits) Console.WriteLine($"[{d.Severity}] {d.Name} {d.Target} | {d.Detail}");
                Console.WriteLine($"Kết nối C2 phát hiện: {hits.Count}"); return hits.Count > 0 ? 2 : 0;
        }
        Usage(); return 1;
    }
    case "service" when pos.Length >= 2:
    {
        var selfExe = System.Diagnostics.Process.GetCurrentProcess().MainModule?.FileName ?? Path.Combine(exeDir, "TinyAV.exe");
        var svcBin = File.Exists(Path.Combine(exeDir, "tinyav-svc.exe"))
            ? $"\\\"{Path.Combine(exeDir, "tinyav-svc.exe")}\\\""
            : $"\\\"{selfExe}\\\" --service";
        string scArgs = pos[1] switch
        {
            "install" => $"create TinyAVService binPath= \"{svcBin}\" start= auto DisplayName= \"TinyAV Protection Service\"",
            "uninstall" => "delete TinyAVService",
            "start" => "start TinyAVService",
            "stop" => "stop TinyAVService",
            "status" => "query TinyAVService",
            _ => ""
        };
        if (scArgs == "") { Usage(); return 1; }
        using var p = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("sc.exe", scArgs) { UseShellExecute = false });
        p?.WaitForExit(15000);
        return p?.ExitCode ?? 1;
    }
    case "test-eicar" when pos.Length >= 2:
    {
        Directory.CreateDirectory(pos[1]);
        var f = Path.Combine(pos[1], "eicar_test.txt");
        File.WriteAllText(f, @"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");
        using var db = OpenDb();
        db.Insert(BitConverter.ToString(HashScanner.ComputeSha256(f)).Replace("-", "").ToLowerInvariant(), "EICAR-Test-File", "test", 2);
        Console.WriteLine("Đã tạo " + f + " và nạp hash vào DB (không dùng bloom.bin sẽ vẫn tra SQLite).");
        return 0;
    }
    default: Usage(); return 1;
}
    }
}
