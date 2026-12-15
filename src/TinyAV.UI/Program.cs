using System.Security.Principal;

namespace TinyAV.UI;

static class Program
{
    [STAThread]
    static void Main(string[] args)
    {
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        TinyAV.Core.AppLog.Info("=== TinyAV UI khởi động (admin=" + IsAdmin() + ") ===");
        Application.ThreadException += (_, e) => TinyAV.Core.AppLog.Error("Unhandled UI exception", e.Exception);
        AppDomain.CurrentDomain.UnhandledException += (_, e) => TinyAV.Core.AppLog.Error("Unhandled exception", e.ExceptionObject as Exception);
        int bi = Array.IndexOf(args, "--basedir");
        string? baseDir = (bi >= 0 && bi + 1 < args.Length) ? args[bi + 1] : null;
        var f = new MainForm(new AppServices(baseDir), args.Contains("--tray"));
        int pi = Array.IndexOf(args, "--page");
        if (pi >= 0 && pi + 1 < args.Length && int.TryParse(args[pi + 1], out var n)) f.Load += (_, _) => f.GoToPage(n);
        var scanArg = args.FirstOrDefault(a => !a.StartsWith("--") && a != baseDir && (File.Exists(a) || Directory.Exists(a)));
        if (scanArg != null) f.Load += (_, _) => f.ScanTargetPath(scanArg);
        Application.Run(f);
    }

    public static bool IsAdmin()
    {
        using var id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }
}
