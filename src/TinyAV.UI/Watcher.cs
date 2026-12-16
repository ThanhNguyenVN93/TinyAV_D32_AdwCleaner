using TinyAV.Core.Behavior;
using TinyAV.Core.Models;

namespace TinyAV.UI;

/// <summary>User-mode Watcher: bọc RealtimeFileWatcher để giám sát thư mục nóng (kể cả thư mục con).</summary>
public sealed class Watcher : IDisposable
{
    private readonly RealtimeFileWatcher _inner;
    public event Action<Detection>? Detected;

    public Watcher(AppServices app)
    {
        _inner = new RealtimeFileWatcher(path =>
        {
            var (orch, db) = app.CreateOrchestrator();
            try { return orch.ScanPaths(new[] { path }, false).ToList(); }
            finally { db.Dispose(); }
        }, includeSubdirectories: true, allUserProfiles: false);
        _inner.Detected += d => Detected?.Invoke(d);
    }

    public void Start() => _inner.Start();
    public void Stop() => _inner.Stop();
    public bool Running => _inner.Running;
    public void Dispose() => _inner.Dispose();
}
