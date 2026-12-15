using System.Runtime.InteropServices;
using SQLitePCL;

namespace TinyAV.Core.Db;

/// <summary>
/// Khởi tạo SQLite native theo cách chịu được single-file (Costura nạp e_sqlite3.dll từ bộ nhớ → Assembly.Location rỗng,
/// khiến Batteries_V2.Init() mặc định bị lỗi). Ta tự LoadLibrary("e_sqlite3") rồi gắn provider dynamic_cdecl.
/// </summary>
internal static class SqliteInit
{
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)] private static extern IntPtr LoadLibrary(string name);
    [DllImport("kernel32", CharSet = CharSet.Ansi)] private static extern IntPtr GetProcAddress(IntPtr h, string name);

    private sealed class Gf : IGetFunctionPointer
    {
        private readonly IntPtr _h; public Gf(IntPtr h) { _h = h; }
        public IntPtr GetFunctionPointer(string name) => GetProcAddress(_h, name);
    }

    private static bool _done;
    private static readonly object L = new();

    public static void Ensure()
    {
        lock (L)
        {
            if (_done) return; _done = true;
            var h = LoadLibrary("e_sqlite3");
            if (h == IntPtr.Zero) h = LoadLibrary(Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "e_sqlite3.dll"));
            if (h == IntPtr.Zero) return; // để Batteries mặc định tự xử lý
            SQLite3Provider_dynamic_cdecl.Setup("e_sqlite3", new Gf(h));
            raw.SetProvider(new SQLite3Provider_dynamic_cdecl());
        }
    }
}
