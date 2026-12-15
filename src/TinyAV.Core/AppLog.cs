using System.Text;

namespace TinyAV.Core;

/// <summary>Log file thread-safe: &lt;exe&gt;\logs\tinyav_yyyyMMdd.log (UTF-8). Lỗi ghi log không bao giờ làm app sập.</summary>
public static class AppLog
{
    private static readonly object L = new();
    public static string Dir { get; private set; } = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "logs");
    public static string CurrentFile => Path.Combine(Dir, $"tinyav_{DateTime.Now:yyyyMMdd}.log");

    public static void Info(string m) => Write("INFO ", m);
    public static void Warn(string m) => Write("WARN ", m);
    public static void Error(string m, Exception? ex = null) => Write("ERROR", ex == null ? m : m + "\n" + ex);

    public static void Detections(IEnumerable<Models.Detection> list)
    {
        foreach (var d in list) Write("FOUND", $"[{d.Severity}] {d.Name} | {d.Target} | {d.Detail}");
    }

    private static void Write(string level, string m)
    {
        try
        {
            lock (L)
            {
                Directory.CreateDirectory(Dir);
                File.AppendAllText(CurrentFile, $"{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff} {level} {m}{Environment.NewLine}", new UTF8Encoding(false));
            }
        }
        catch { }
    }
}
