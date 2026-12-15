using System.Collections.Concurrent;
using TinyAV.Core.Models;

namespace TinyAV.Core.Behavior;

/// <summary>
/// Anti-Ransomware Canary + phát hiện đổi tên/sửa hàng loạt:
/// đặt file mồi ẩn trong thư mục người dùng và giám sát biến động bất thường.
/// </summary>
public sealed class CanaryGuard : IDisposable
{
    public const string CanaryPrefix = ".tinyav_canary_";
    public static readonly string[] CanaryNames = { ".tinyav_canary_01.docx", ".tinyav_canary_02.xlsx", ".tinyav_canary_03.pdf" };
    private static readonly byte[] CanaryContent = System.Text.Encoding.UTF8.GetBytes("TINYAV-CANARY-DO-NOT-MODIFY-2026");

    private readonly List<string> _dirs;
    private readonly Scanners.WhitelistManager? _wl;
    private readonly List<FileSystemWatcher> _watchers = new();
    private readonly List<string> _canaryPaths = new();
    private readonly ConcurrentQueue<DateTime> _burst = new();
    private readonly object _lock = new();
    private bool _disposed;

    public bool AutoSuspend { get; set; }
    public int BurstThreshold { get; set; } = 25;
    public TimeSpan BurstWindow { get; set; } = TimeSpan.FromSeconds(3);
    public event Action<Detection>? Detected;

    public CanaryGuard(IEnumerable<string>? watchDirs = null, Scanners.WhitelistManager? wl = null)
    {
        _dirs = (watchDirs ?? DefaultDirs()).Where(Directory.Exists).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        _wl = wl;
    }

    public static IEnumerable<string> DefaultDirs()
    {
        yield return Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
        yield return Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments);
        yield return Environment.GetFolderPath(Environment.SpecialFolder.MyPictures);
    }

    public void Start()
    {
        lock (_lock)
        {
            if (_watchers.Count > 0 || _disposed) return;
            foreach (var dir in _dirs)
            {
                DeployCanaries(dir);
                var fw = new FileSystemWatcher(dir)
                {
                    IncludeSubdirectories = false,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                    EnableRaisingEvents = true
                };
                fw.Changed += (_, e) => OnEvent(e.FullPath, "Changed");
                fw.Renamed += (_, e) => OnRenamed(e.OldFullPath, e.FullPath);
                fw.Deleted += (_, e) => OnEvent(e.FullPath, "Deleted");
                _watchers.Add(fw);
            }
        }
    }

    private void DeployCanaries(string dir)
    {
        foreach (var name in CanaryNames)
        {
            var p = Path.Combine(dir, name);
            try
            {
                if (!File.Exists(p))
                {
                    File.WriteAllBytes(p, CanaryContent);
                    File.SetAttributes(p, FileAttributes.Hidden);
                }
                _canaryPaths.Add(p);
            }
            catch { }
        }
    }

    private void OnRenamed(string oldPath, string newPath)
    {
        if (IsCanary(oldPath))
        {
            Raise("Ransomware.CanaryTampered", oldPath, $"File mồi bị đổi tên thành {Path.GetFileName(newPath)}");
            return;
        }
        RecordBurst(newPath);
    }

    private void OnEvent(string path, string kind)
    {
        if (IsCanary(path))
        {
            if (kind == "Changed")
            {
                try
                {
                    if (File.Exists(path) && File.ReadAllBytes(path).SequenceEqual(CanaryContent)) return;
                }
                catch { }
            }
            Raise("Ransomware.CanaryTampered", path, $"File mồi bị {kind} trái phép");
            return;
        }
        if (kind is "Changed") RecordBurst(path);
    }

    private static bool IsCanary(string path) =>
        Path.GetFileName(path).StartsWith(CanaryPrefix, StringComparison.OrdinalIgnoreCase);

    private void RecordBurst(string path)
    {
        var now = DateTime.UtcNow;
        _burst.Enqueue(now);
        while (_burst.TryPeek(out var old) && now - old > BurstWindow) _burst.TryDequeue(out _);
        if (_burst.Count >= BurstThreshold)
        {
            while (_burst.TryDequeue(out _)) { }
            Raise("Ransomware.MassModify", Path.GetDirectoryName(path) ?? path, $"Phát hiện >= {BurstThreshold} thao tác ghi/đổi tên trong {BurstWindow.TotalSeconds:F0}s");
        }
    }

    private void Raise(string name, string target, string detail)
    {
        if (AutoSuspend && _wl != null)
        {
            var suspended = ProcessContainment.TrySuspendSuspicious(_wl);
            if (suspended.Count > 0)
                detail += " | Đã đóng băng: " + string.Join(", ", suspended.Select(s => $"{s.Name}({s.Pid})"));
        }
        Detected?.Invoke(new Detection(DetectionKind.Process, Severity.Critical, name, target, detail));
    }

    public void Stop()
    {
        lock (_lock)
        {
            foreach (var w in _watchers) w.Dispose();
            _watchers.Clear();
            foreach (var p in _canaryPaths)
            {
                try
                {
                    if (File.Exists(p))
                    {
                        File.SetAttributes(p, FileAttributes.Normal);
                        File.Delete(p);
                    }
                }
                catch { }
            }
            _canaryPaths.Clear();
        }
    }

    public void Dispose()
    {
        _disposed = true;
        Stop();
    }
}
