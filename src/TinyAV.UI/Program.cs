using System.IO.Pipes;
using System.Security.Principal;

namespace TinyAV.UI;

static class Program
{
    private const string MutexName = @"Local\TinyAV_UI_SingleInstance";
    private const string PipeName = "TinyAV_UI_IPC";

    [STAThread]
    static void Main(string[] args)
    {
        int bi = Array.IndexOf(args, "--basedir");
        string? baseDir = (bi >= 0 && bi + 1 < args.Length) ? args[bi + 1] : null;
        var resolvedDir = TinyAV.Core.AppPaths.ResolveDataDir(baseDir);
        TinyAV.Core.AppLog.Configure("ui", resolvedDir);
        var scanArg = args.FirstOrDefault(a => !a.StartsWith("--") && a != baseDir && (File.Exists(a) || Directory.Exists(a)));

        bool createdNew;
        var mutex = new Mutex(true, MutexName, out createdNew);
        if (!createdNew && args.Contains("--wait"))
        {
            for (int i = 0; i < 20 && !createdNew; i++)
            {
                Thread.Sleep(150);
                mutex.Dispose();
                mutex = new Mutex(true, MutexName, out createdNew);
            }
        }
        if (!createdNew)
        {
            SignalExisting(scanArg != null ? "SCAN:" + scanArg : "SHOW");
            mutex.Dispose();
            return;
        }

        try
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            TinyAV.Core.AppLog.Info("=== TinyAV UI khởi động (admin=" + IsAdmin() + ") ===");
            Application.ThreadException += (_, e) => TinyAV.Core.AppLog.Error("Unhandled UI exception", e.Exception);
            AppDomain.CurrentDomain.UnhandledException += (_, e) => TinyAV.Core.AppLog.Error("Unhandled exception", e.ExceptionObject as Exception);

            var f = new MainForm(new AppServices(baseDir), args.Contains("--tray"));
            StartIpcServer(f);
            int pi = Array.IndexOf(args, "--page");
            if (pi >= 0 && pi + 1 < args.Length && int.TryParse(args[pi + 1], out var n)) f.Load += (_, _) => f.GoToPage(n);
            if (scanArg != null) f.Load += (_, _) => f.ScanTargetPath(scanArg);
            Application.Run(f);
        }
        finally
        {
            try { mutex.ReleaseMutex(); } catch { }
            mutex.Dispose();
        }
    }

    private static void SignalExisting(string msg)
    {
        try
        {
            using var client = new NamedPipeClientStream(".", PipeName, PipeDirection.Out);
            client.Connect(1000);
            using var sw = new StreamWriter(client);
            sw.WriteLine(msg);
            sw.Flush();
        }
        catch { }
    }

    private static void StartIpcServer(MainForm form)
    {
        var t = new Thread(() =>
        {
            while (!form.IsDisposed)
            {
                try
                {
                    using var srv = new NamedPipeServerStream(PipeName, PipeDirection.In, 1);
                    srv.WaitForConnection();
                    using var sr = new StreamReader(srv);
                    var msg = sr.ReadLine();
                    if (string.IsNullOrEmpty(msg) || form.IsDisposed) continue;
                    form.BeginInvoke(new Action(() =>
                    {
                        form.Show();
                        form.WindowState = FormWindowState.Normal;
                        form.ShowInTaskbar = true;
                        form.Activate();
                        if (msg!.StartsWith("SCAN:", StringComparison.Ordinal))
                            form.ScanTargetPath(msg.Substring(5));
                    }));
                }
                catch { Thread.Sleep(200); }
            }
        }) { IsBackground = true };
        t.Start();
    }

    public static bool IsAdmin()
    {
        using var id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }
}
