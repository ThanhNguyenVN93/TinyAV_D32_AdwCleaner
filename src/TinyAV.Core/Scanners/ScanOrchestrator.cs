using System.Collections.Concurrent;
using TinyAV.Core.Models;

namespace TinyAV.Core.Scanners;

public sealed record ScanTarget(string Path, int MaxDepth = -1);

public sealed class ScanOrchestrator
{
    private readonly HashScanner _hash;
    private readonly HeuristicScanner _heur;
    private readonly PersistenceScanner _pers;
    private readonly BrowserScanner _browser;
    private readonly WhitelistManager _wl;
    private readonly YaraScanner? _yara;
    private readonly AmsiScanner? _amsi;
    private readonly Network.NetworkGuard? _net;
    private readonly ArchiveScanner _archive;
    private readonly OfficeMacroScanner _office;
    private readonly PdfScanner _pdf;

    public ScanOrchestrator(HashScanner hash, HeuristicScanner heur, PersistenceScanner pers, BrowserScanner browser, WhitelistManager wl, YaraScanner? yara = null, AmsiScanner? amsi = null, Network.NetworkGuard? net = null)
    { _hash = hash; _heur = heur; _pers = pers; _browser = browser; _wl = wl; _yara = yara; _amsi = amsi; _net = net; _archive = new ArchiveScanner(hash, wl, yara, amsi); _office = new OfficeMacroScanner(wl, yara, amsi); _pdf = new PdfScanner(wl, yara, amsi); }

    private readonly ConcurrentDictionary<string, byte> _seenMap = new(StringComparer.OrdinalIgnoreCase);
    public long FilesChecked;
    public event Action<string>? Progress;

    /// <summary>Quick Scan: thư mục nóng với độ sâu giới hạn (AdwCleaner-style) để xong trong vài chục giây.</summary>
    public static List<ScanTarget> QuickTargets()
    {
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var list = new List<ScanTarget>
        {
            new(Path.Combine(profile, "Downloads"), 6), new(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), 6),
            new(Path.GetTempPath(), 4), new(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), 3),
            new(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), 3),
            new(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), 3), new(@"C:\Users\Public", 4)
        };
        foreach (var od in OfficeMacroScanner.OfficeStartupDirs()) list.Add(new ScanTarget(od, 2));
        foreach (var d in RemovableDrives()) list.Add(new ScanTarget(d, -1));
        return list.Where(t => Directory.Exists(t.Path)).GroupBy(t => t.Path, StringComparer.OrdinalIgnoreCase).Select(g => g.First()).ToList();
    }

    private static readonly HashSet<string> SkipDirNames = new(StringComparer.OrdinalIgnoreCase)
    { "node_modules", ".git", "Cache", "Code Cache", "GPUCache", "CacheStorage", "Service Worker", "IndexedDB", "Crashpad", "WebCache", "INetCache", "$RECYCLE.BIN", "System Volume Information" };

    public static IEnumerable<string> RemovableDrives() =>
        DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Removable && d.IsReady).Select(d => d.RootDirectory.FullName);

    public static IEnumerable<string> EnumerateFiles(string root, int maxDepth = -1)
    {
        var stack = new Stack<(string Dir, int Depth)>(); stack.Push((root, 0));
        while (stack.Count > 0)
        {
            var (dir, depth) = stack.Pop();
            IEnumerable<string> files = Array.Empty<string>(), dirs = Array.Empty<string>();
            try { files = Directory.EnumerateFiles(dir); if (maxDepth < 0 || depth < maxDepth) dirs = Directory.EnumerateDirectories(dir); } catch { }
            foreach (var f in files) yield return f;
            foreach (var d in dirs)
            {
                if (SkipDirNames.Contains(System.IO.Path.GetFileName(d))) continue;
                try { if (File.GetAttributes(d).HasFlag(FileAttributes.ReparsePoint)) continue; } catch { continue; }
                stack.Push((d, depth + 1));
            }
        }
    }

    public List<Detection> ScanPaths(IEnumerable<string> roots, bool system, CancellationToken ct = default)
        => ScanPaths(roots.Select(r => new ScanTarget(r)), system, false, ct);

    public List<Detection> ScanPaths(IEnumerable<ScanTarget> targets, bool system, bool quick, CancellationToken ct = default)
    {
        var results = new ConcurrentBag<Detection>();
        _lite = quick;
        if (system)
        {
            Progress?.Invoke("Process đang chạy");
            foreach (var img in ProcessScanner.RunningImages())
            {
                ct.ThrowIfCancellationRequested();
                ScanOne(img, results, force: true);
                var rd = ProcessScanner.CheckRiskyLocation(img, _wl);
                if (rd != null) results.Add(rd);
            }
            Progress?.Invoke("Persistence");
            foreach (var d in _pers.Scan()) results.Add(d);
            Progress?.Invoke("WMI");
            foreach (var d in WmiScanner.Scan()) results.Add(d);
            Progress?.Invoke("Boot Sectors");
            foreach (var d in BootSectorScanner.Scan(_yara)) results.Add(d);
            Progress?.Invoke("Browsers");
            foreach (var d in _browser.Scan()) results.Add(d);
            if (_net != null) { Progress?.Invoke("Network C2"); foreach (var d in _net.ScanActiveConnections()) results.Add(d); }
        }
        foreach (var t in targets)
        {
            Progress?.Invoke(t.Path);
            if (File.Exists(t.Path)) { ScanOne(t.Path, results); continue; }
            Parallel.ForEach(EnumerateFiles(t.Path, t.MaxDepth), new ParallelOptions { CancellationToken = ct, MaxDegreeOfParallelism = Math.Max(2, Environment.ProcessorCount / 2) },
                f => ScanOne(f, results));
        }
        SaveCache();
        return results.GroupBy(d => d.Name + "|" + d.Target, StringComparer.OrdinalIgnoreCase).Select(g => g.First())
            .OrderByDescending(d => d.Severity).ThenBy(d => d.Target).ToList();
    }

    // ---- Cache "file sạch" (path|size|mtime) — lần quét sau bỏ qua file không đổi. Mất hiệu lực khi DB/rules đổi (stamp). ----
    private bool _lite;
    private readonly ConcurrentDictionary<string, string> _cache = new(StringComparer.OrdinalIgnoreCase);
    private string? _cachePath; private string _cacheStamp = "";

    public void UseCache(string path, string stamp)
    {
        _cachePath = path; _cacheStamp = stamp;
        try
        {
            if (!File.Exists(path)) return;
            var lines = File.ReadAllLines(path, System.Text.Encoding.UTF8);
            if (lines.Length == 0 || lines[0] != stamp) return;
            foreach (var l in lines.Skip(1)) { int i = l.LastIndexOf('|'); if (i > 0) _cache[l.Substring(0, i)] = l.Substring(i + 1); }
        }
        catch { }
    }

    private void SaveCache()
    {
        if (_cachePath == null) return;
        try { File.WriteAllLines(_cachePath, new[] { _cacheStamp }.Concat(_cache.Select(kv => kv.Key + "|" + kv.Value)), System.Text.Encoding.UTF8); } catch { }
    }

    private static string Sig(string f) { var fi = new FileInfo(f); return fi.Length + ":" + fi.LastWriteTimeUtc.Ticks; }

    private void ScanOne(string f, ConcurrentBag<Detection> results, bool force = false)
    {
        if (_wl.IsPathExcluded(f)) return;
        if (force && !_seenMap.TryAdd(f, 0)) return;
        Interlocked.Increment(ref FilesChecked);
        var name = Path.GetFileName(f);
        bool isZip = ArchiveScanner.IsArchive(f);
        bool isOffice = OfficeMacroScanner.IsOfficeFile(f);
        bool isPdf = PdfScanner.IsPdf(f);
        bool relevant = isZip || isOffice || isPdf || HashScanner.ShouldScan(f) || HeuristicScanner.HasRlo(name) || name.Equals("autorun.inf", StringComparison.OrdinalIgnoreCase);
        if (!relevant) return;
        string? sig = null;
        try { sig = Sig(f); if (_cachePath != null && _cache.TryGetValue(f, out var c) && c == sig) return; } catch { return; }
        if (isZip)
        {
            bool zany = false;
            foreach (var d in _archive.ScanZip(f)) { results.Add(d); zany = true; }
            if (!zany && sig != null) _cache[f] = sig;
            return;
        }
        var h = _hash.ScanFile(f);
        if (h != null) { results.Add(WithZone(h, f)); return; }
        if (isOffice)
        {
            bool oany = false;
            foreach (var d in _office.ScanFile(f)) { results.Add(WithZone(d, f)); oany = true; }
            if (!oany && sig != null) _cache[f] = sig;
            return;
        }
        if (isPdf)
        {
            bool pany = false;
            foreach (var d in _pdf.ScanFile(f)) { results.Add(WithZone(d, f)); pany = true; }
            if (!pany && sig != null) _cache[f] = sig;
            return;
        }
        // Chế độ nhanh: DLL/SYS chỉ kiểm tra hash (chữ ký + YARA từng DLL quá tốn thời gian)
        var ext = Path.GetExtension(f).ToLowerInvariant();
        bool deep = !(_lite && (ext == ".dll" || ext == ".sys")) || force;
        bool any = false;
        if (deep)
        {
            foreach (var d in _heur.ScanFile(f)) { results.Add(WithZone(d, f)); any = true; }
            bool yaraHit = false;
            if (_yara != null) foreach (var d in _yara.ScanFile(f)) { results.Add(WithZone(d, f)); any = true; yaraHit = true; }
            if (!yaraHit && _amsi != null)
            {
                var ad = _amsi.ScanFile(f);
                if (ad != null) { results.Add(WithZone(ad, f)); any = true; }
            }
            if (!_lite) foreach (var d in AdsScanner.ScanFile(f, _wl)) { results.Add(d); any = true; }
        }
        if (!any && sig != null) _cache[f] = sig;
    }

    private static Detection WithZone(Detection d, string filePath)
    {
        var host = AdsScanner.ReadZoneHostUrl(filePath);
        if (string.IsNullOrEmpty(host)) return d;
        var detail = string.IsNullOrEmpty(d.Detail) ? $"Nguồn tải: {host}" : $"{d.Detail} | Nguồn tải: {host}";
        return d with { Detail = detail };
    }
}
