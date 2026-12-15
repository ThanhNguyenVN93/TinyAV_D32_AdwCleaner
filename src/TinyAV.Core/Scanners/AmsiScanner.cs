using System.Runtime.InteropServices;
using TinyAV.Core.Models;

namespace TinyAV.Core.Scanners;

/// <summary>
/// Fallback qua Windows AMSI (amsi.dll): tận dụng engine AV đang đăng ký trên hệ thống
/// (Windows Defender hoặc AV bên thứ 3) cho các file/script chưa bị Hash/YARA bắt.
/// </summary>
public sealed class AmsiScanner : IDisposable
{
    private const int AmsiResultDetected = 32768;
    private const long MaxBytes = 10 * 1024 * 1024; // 10 MB

    private static readonly HashSet<string> TargetExts = new(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".sys", ".scr", ".com",
        ".ps1", ".psm1", ".psd1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".bat", ".cmd"
    };

    private static readonly HashSet<string> ScriptExts = new(StringComparer.OrdinalIgnoreCase)
    {
        ".ps1", ".psm1", ".psd1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh", ".hta", ".bat", ".cmd"
    };

    private readonly WhitelistManager _wl;
    private readonly object _lock = new();
    private IntPtr _ctx;
    private IntPtr _session;
    private bool _disposed;

    public bool IsAvailable { get; private set; }

    public AmsiScanner(WhitelistManager wl)
    {
        _wl = wl;
        try
        {
            if (AmsiInitialize("TinyAV", out _ctx) == 0 && _ctx != IntPtr.Zero)
            {
                if (AmsiOpenSession(_ctx, out _session) == 0 && _session != IntPtr.Zero)
                    IsAvailable = true;
                else
                {
                    AmsiUninitialize(_ctx);
                    _ctx = IntPtr.Zero;
                }
            }
        }
        catch
        {
            IsAvailable = false;
        }
    }

    public static bool IsDetectedResult(int amsiResult) => amsiResult >= AmsiResultDetected;

    public static bool ShouldScan(string path) => TargetExts.Contains(Path.GetExtension(path));

    public Detection? ScanFile(string path)
    {
        if (!IsAvailable || _disposed || !ShouldScan(path) || _wl.IsPathExcluded(path))
            return null;

        try
        {
            var fi = new FileInfo(path);
            if (!fi.Exists || fi.Length == 0 || fi.Length > MaxBytes)
                return null;

            // Bỏ qua PE đã ký số hợp lệ để tránh chậm và giảm báo nhầm
            if (!ScriptExts.Contains(fi.Extension))
            {
                var (valid, _) = SignatureVerifier.Verify(path);
                if (valid) return null;
            }

            var data = File.ReadAllBytes(path);
            return ScanBuffer(data, path);
        }
        catch
        {
            return null;
        }
    }

    public Detection? ScanBuffer(byte[] data, string contentName)
    {
        if (!IsAvailable || _disposed || data.Length == 0)
            return null;

        lock (_lock)
        {
            if (!IsAvailable || _disposed) return null;
            int hr = AmsiScanBuffer(_ctx, data, (uint)data.Length, contentName, _session, out int result);
            if (hr != 0) return null;
            if (IsDetectedResult(result))
                return new Detection(DetectionKind.Amsi, Severity.Critical, "AMSI.Detected", contentName,
                    $"Windows AMSI phát hiện mối đe dọa (code={result})");
            return null;
        }
    }

    public void Dispose()
    {
        lock (_lock)
        {
            if (_disposed) return;
            _disposed = true;
            IsAvailable = false;
            try
            {
                if (_session != IntPtr.Zero && _ctx != IntPtr.Zero) AmsiCloseSession(_ctx, _session);
                if (_ctx != IntPtr.Zero) AmsiUninitialize(_ctx);
            }
            catch { }
            _session = IntPtr.Zero;
            _ctx = IntPtr.Zero;
        }
    }

    [DllImport("amsi.dll", CharSet = CharSet.Unicode, CallingConvention = CallingConvention.StdCall)]
    private static extern int AmsiInitialize(string appName, out IntPtr amsiContext);

    [DllImport("amsi.dll", CallingConvention = CallingConvention.StdCall)]
    private static extern void AmsiUninitialize(IntPtr amsiContext);

    [DllImport("amsi.dll", CallingConvention = CallingConvention.StdCall)]
    private static extern int AmsiOpenSession(IntPtr amsiContext, out IntPtr amsiSession);

    [DllImport("amsi.dll", CallingConvention = CallingConvention.StdCall)]
    private static extern void AmsiCloseSession(IntPtr amsiContext, IntPtr amsiSession);

    [DllImport("amsi.dll", CharSet = CharSet.Unicode, CallingConvention = CallingConvention.StdCall)]
    private static extern int AmsiScanBuffer(IntPtr amsiContext, byte[] buffer, uint length, string contentName, IntPtr amsiSession, out int result);
}
