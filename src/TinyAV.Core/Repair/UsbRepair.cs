namespace TinyAV.Core.Repair;

public sealed record UsbRepairResult(int Unhidden, int AutorunBackedUp, List<string> Errors);

public static class UsbRepair
{
    private static readonly string[] SkipDirs = { "System Volume Information", "$RECYCLE.BIN", "Recovery", "$Recycle.Bin" };

    /// <summary>Gỡ Hidden/System đệ quy (bỏ qua thư mục hệ thống chuẩn) và cách ly autorun.inf (đổi tên .bak, không xóa).</summary>
    public static UsbRepairResult Repair(string root)
    {
        int un = 0, ar = 0; var errs = new List<string>();
        void Walk(string dir, bool top)
        {
            IEnumerable<string> entries;
            try { entries = Directory.EnumerateFileSystemEntries(dir).ToList(); }
            catch (Exception e) { errs.Add(e.Message); return; }
            foreach (var e in entries)
            {
                try
                {
                    var name = Path.GetFileName(e);
                    var attr = File.GetAttributes(e);
                    bool isDir = attr.HasFlag(FileAttributes.Directory);
                    if (isDir && SkipDirs.Contains(name, StringComparer.OrdinalIgnoreCase)) continue;
                    if (!isDir && top && name.Equals("autorun.inf", StringComparison.OrdinalIgnoreCase))
                    {
                        File.SetAttributes(e, FileAttributes.Normal);
                        { var bak = e + ".tinyav.bak"; if (File.Exists(bak)) File.Delete(bak); File.Move(e, bak); } ar++; continue;
                    }
                    if ((attr & (FileAttributes.Hidden | FileAttributes.System)) != 0)
                    {
                        File.SetAttributes(e, attr & ~(FileAttributes.Hidden | FileAttributes.System)); un++;
                    }
                    if (isDir && !attr.HasFlag(FileAttributes.ReparsePoint)) Walk(e, false);
                }
                catch (Exception ex) { errs.Add($"{e}: {ex.Message}"); }
            }
        }
        Walk(root, true);
        return new(un, ar, errs);
    }
}
