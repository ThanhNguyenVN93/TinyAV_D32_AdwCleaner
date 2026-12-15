using TinyAV.Core.Models;
using TinyAV.Core.Scanners;

namespace TinyAV.UI;

/// <summary>User-mode Watcher: FileSystemWatcher trên thư mục nóng (Created/Renamed) → quét file mới.</summary>
public sealed class Watcher : IDisposable
{
    private static readonly HashSet<string> Ext = new(StringComparer.OrdinalIgnoreCase) { ".exe", ".msi", ".ps1", ".vbs", ".bat", ".lnk", ".scr", ".com", ".cmd", ".js", ".zip", ".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".pdf" };
    private readonly AppServices _app;
    private readonly List<FileSystemWatcher> _w = new();
    public event Action<Detection>? Detected;

    public Watcher(AppServices app) => _app = app;

    public void Start()
    {
        if (_w.Count > 0) return;
        var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        foreach (var dir in new[] { Path.Combine(profile, "Downloads"), Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), Path.GetTempPath(), Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData) }.Distinct())
        {
            if (!Directory.Exists(dir)) continue;
            var fw = new FileSystemWatcher(dir) { NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite, EnableRaisingEvents = true };
            fw.Created += (_, e) => OnFile(e.FullPath);
            fw.Renamed += (_, e) => OnFile(e.FullPath);
            _w.Add(fw);
        }
    }

    public void Stop() { foreach (var w in _w) w.Dispose(); _w.Clear(); }
    public bool Running => _w.Count > 0;

    private async void OnFile(string path)
    {
        try
        {
            if (!Ext.Contains(Path.GetExtension(path)) && !ArchiveScanner.IsArchive(path)) return;
            await Task.Delay(200); // chờ file ghi xong
            for (int i = 0; i < 10 && IsLocked(path); i++) await Task.Delay(300);
            var (orch, db) = _app.CreateOrchestrator();
            try { foreach (var d in await Task.Run(() => orch.ScanPaths(new[] { path }, false))) Detected?.Invoke(d); }
            finally { db.Dispose(); }
        }
        catch { }
    }

    private static bool IsLocked(string p)
    {
        try { using var fs = new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.Read); return false; }
        catch (FileNotFoundException) { return false; }
        catch (IOException) { return true; }
    }

    public void Dispose() => Stop();
}
