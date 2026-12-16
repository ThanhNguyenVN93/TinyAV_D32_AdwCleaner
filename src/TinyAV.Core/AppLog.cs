using System.Diagnostics;
using System.Text;

namespace TinyAV.Core;

/// <summary>
/// Log file thread-safe &amp; multi-process safe trong thư mục ẩn Windows:
/// - Theo thành phần &amp; ngày: &lt;dataDir&gt;\logs\&lt;ui|cli|service&gt;\yyyy-MM-dd.log
/// - Log chung mọi thành phần: &lt;dataDir&gt;\logs\all\yyyy-MM-dd.log
/// </summary>
public static class AppLog
{
    private static readonly object L = new();
    private static readonly UTF8Encoding Utf8NoBom = new(false);

    public static string Dir { get; private set; } = Path.Combine(AppPaths.ResolveDataDir(), "logs");
    public static string Channel { get; private set; } = DetectChannel();

    public static string CurrentFile => Path.Combine(Dir, Channel, $"{DateTime.Now:yyyy-MM-dd}.log");
    public static string CombinedFile => Path.Combine(Dir, "all", $"{DateTime.Now:yyyy-MM-dd}.log");

    public static void Configure(string channel, string? baseDir = null)
    {
        lock (L)
        {
            if (!string.IsNullOrWhiteSpace(channel)) Channel = Sanitize(channel);
            if (!string.IsNullOrWhiteSpace(baseDir)) Dir = Path.Combine(Path.GetFullPath(baseDir!), "logs");
        }
    }

    public static void Info(string m) => Write("INFO ", m);
    public static void Warn(string m) => Write("WARN ", m);
    public static void Error(string m, Exception? ex = null) => Write("ERROR", ex == null ? m : m + "\n" + ex);

    public static void Detections(IEnumerable<Models.Detection> list)
    {
        foreach (var d in list)
            Write("FOUND", $"[{d.Severity}][{d.Kind}] {d.Name} | {d.Target} | {d.Detail ?? "-"}{(d.Sha256 != null ? " | sha256=" + d.Sha256 : "")}");
    }

    private static void Write(string level, string m)
    {
        try
        {
            int pid = Process.GetCurrentProcess().Id;
            int tid = Environment.CurrentManagedThreadId;
            var line = $"{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff} [pid:{pid}|tid:{tid}|{Channel}] {level} {m}{Environment.NewLine}";
            lock (L)
            {
                AppendWithFallback(CurrentFile, Path.Combine(Channel, $"{DateTime.Now:yyyy-MM-dd}.log"), line);
                AppendWithFallback(CombinedFile, Path.Combine("all", $"{DateTime.Now:yyyy-MM-dd}.log"), line);
            }
        }
        catch { }
    }

    private static void AppendWithFallback(string primaryFile, string relativePath, string line)
    {
        var bytes = Utf8NoBom.GetBytes(line);
        if (TryAppendSafe(primaryFile, bytes)) return;

        var localLogs = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "TinyAV", "logs", relativePath);
        if (!string.Equals(Path.GetFullPath(localLogs), Path.GetFullPath(primaryFile), StringComparison.OrdinalIgnoreCase) &&
            TryAppendSafe(localLogs, bytes))
            return;

        var tempLogs = Path.Combine(Path.GetTempPath(), "TinyAV", "logs", relativePath);
        TryAppendSafe(tempLogs, bytes);
    }

    private static bool TryAppendSafe(string file, byte[] bytes)
    {
        try
        {
            var parent = Path.GetDirectoryName(file);
            if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent!);
            for (int i = 0; i < 3; i++)
            {
                try
                {
                    using var fs = new FileStream(file, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
                    fs.Write(bytes, 0, bytes.Length);
                    return true;
                }
                catch (IOException) { Thread.Sleep(15); }
            }
        }
        catch { }
        return false;
    }

    private static string DetectChannel()
    {
        try
        {
            var n = Process.GetCurrentProcess().ProcessName.ToLowerInvariant();
            if (n.Contains("svc")) return "service";
            if (n.Contains("cli")) return "cli";
            if (n.Contains("tinyav")) return "ui";
            return Sanitize(n);
        }
        catch { return "app"; }
    }

    private static string Sanitize(string s)
    {
        foreach (var c in Path.GetInvalidFileNameChars()) s = s.Replace(c, '_');
        return s.Trim().ToLowerInvariant();
    }
}
