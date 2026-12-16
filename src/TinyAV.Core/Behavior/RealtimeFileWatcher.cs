using System.Collections.Concurrent;
using TinyAV.Core.Models;
using TinyAV.Core.Scanners;

namespace TinyAV.Core.Behavior;

/// <summary>
/// FileSystemWatcher dùng chung cho cả UI và TinyAVService (hỗ trợ IncludeSubdirectories và nhiều user profile).
/// </summary>
public sealed class RealtimeFileWatcher : IDisposable
{
    private static readonly HashSet<string> Ext = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".sys", ".msi", ".ps1", ".vbs", ".bat", ".lnk", ".scr", ".com", ".cmd", ".js",
        ".zip", ".rar", ".7z", ".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".pdf"
    };

    private readonly Func<string, IEnumerable<Detection>> _scanFile;
    private readonly bool _includeSubdirs;
    private readonly bool _allUserProfiles;
    private readonly List<FileSystemWatcher> _watchers = new();
    private readonly ConcurrentDictionary<string, DateTime> _recent = new(StringComparer.OrdinalIgnoreCase);

    public event Action<Detection>? Detected;
    public bool Running => _watchers.Count > 0;

    public RealtimeFileWatcher(Func<string, IEnumerable<Detection>> scanFile, bool includeSubdirectories = true, bool allUserProfiles = false)
    {
        _scanFile = scanFile;
        _includeSubdirs = includeSubdirectories;
        _allUserProfiles = allUserProfiles;
    }

    public void Start()
    {
        if (_watchers.Count > 0) return;
        foreach (var dir in GetWatchDirectories())
        {
            if (!Directory.Exists(dir)) continue;
            try
            {
                var fw = new FileSystemWatcher(dir)
                {
                    IncludeSubdirectories = _includeSubdirs,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite,
                    InternalBufferSize = 32768,
                    EnableRaisingEvents = true
                };
                fw.Created += (_, e) => OnFile(e.FullPath);
                fw.Renamed += (_, e) => OnFile(e.FullPath);
                _watchers.Add(fw);
            }
            catch (Exception ex)
            {
                AppLog.Warn($"RealtimeFileWatcher: không thể theo dõi {dir}: {ex.Message}");
            }
        }
        AppLog.Info($"RealtimeFileWatcher bật: đang theo dõi {_watchers.Count} thư mục (subdirs={_includeSubdirs}, allUsers={_allUserProfiles})");
    }

    public void Stop()
    {
        foreach (var w in _watchers)
        {
            try { w.Dispose(); } catch { }
        }
        _watchers.Clear();
    }

    private IEnumerable<string> GetWatchDirectories()
    {
        var dirs = new List<string>
        {
            Path.GetTempPath(),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData)
        };
        var winTemp = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp");
        if (Directory.Exists(winTemp)) dirs.Add(winTemp);

        if (_allUserProfiles)
        {
            var usersRoot = Path.GetDirectoryName(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile).TrimEnd('\\'));
            if (!string.IsNullOrEmpty(usersRoot) && Directory.Exists(usersRoot))
            {
                foreach (var userDir in Directory.GetDirectories(usersRoot!))
                {
                    var name = Path.GetFileName(userDir);
                    if (name.Equals("Default", StringComparison.OrdinalIgnoreCase) ||
                        name.Equals("Default User", StringComparison.OrdinalIgnoreCase) ||
                        name.Equals("All Users", StringComparison.OrdinalIgnoreCase)) continue;
                    dirs.Add(Path.Combine(userDir, "Downloads"));
                    dirs.Add(Path.Combine(userDir, "Desktop"));
                    dirs.Add(Path.Combine(userDir, "AppData", "Local", "Temp"));
                    dirs.Add(Path.Combine(userDir, "AppData", "Roaming"));
                }
            }
        }
        else
        {
            var profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            dirs.Add(Path.Combine(profile, "Downloads"));
            dirs.Add(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory));
            dirs.Add(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData));
        }

        return dirs.Select(d => d.TrimEnd('\\')).Distinct(StringComparer.OrdinalIgnoreCase);
    }

    private async void OnFile(string path)
    {
        try
        {
            if (string.IsNullOrEmpty(path)) return;
            var lower = path.ToLowerInvariant();
            if (lower.Contains(@"\tinyav\") || lower.Contains(".tinyav_canary_") || lower.EndsWith(".quar") || lower.EndsWith(".meta.json"))
                return;

            var ext = Path.GetExtension(path);
            if (!Ext.Contains(ext) && !ArchiveScanner.IsArchive(path)) return;

            var now = DateTime.UtcNow;
            if (_recent.TryGetValue(path, out var prev) && (now - prev).TotalSeconds < 2) return;
            _recent[path] = now;
            if (_recent.Count > 500) _recent.Clear();

            await Task.Delay(200);
            for (int i = 0; i < 10 && IsLocked(path); i++) await Task.Delay(300);
            if (!File.Exists(path)) return;

            foreach (var d in await Task.Run(() => _scanFile(path)))
                Detected?.Invoke(d);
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
