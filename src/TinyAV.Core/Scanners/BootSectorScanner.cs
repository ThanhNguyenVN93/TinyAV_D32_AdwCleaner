using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using TinyAV.Core.Models;

namespace TinyAV.Core.Scanners;

/// <summary>
/// Đọc 512 byte MBR (PhysicalDrive0) và VBR các ổ đĩa sẵn sàng (chế độ chỉ đọc, cần Admin cho raw disk)
/// để quét bằng YARA / kiểm tra chữ ký boot sector.
/// </summary>
public static class BootSectorScanner
{
    public static byte[]? ReadSector(string devicePath, int bytes = 512)
    {
        try
        {
            using var h = CreateFileW(devicePath, 0x80000000 /* GENERIC_READ */, 0x00000003 /* READ|WRITE */, IntPtr.Zero, 3 /* OPEN_EXISTING */, 0, IntPtr.Zero);
            if (h.IsInvalid) return null;
            using var fs = new FileStream(h, FileAccess.Read);
            var buf = new byte[bytes];
            int n = fs.Read(buf, 0, buf.Length);
            return n == bytes ? buf : null;
        }
        catch { return null; }
    }

    public static IEnumerable<Detection> Scan(YaraScanner? yara)
    {
        if (yara == null) yield break;
        var targets = new List<string> { @"\\.\PhysicalDrive0" };
        foreach (var d in DriveInfo.GetDrives().Where(d => d.IsReady && (d.DriveType == DriveType.Fixed || d.DriveType == DriveType.Removable)))
            targets.Add(@"\\.\" + d.Name.TrimEnd('\\'));

        foreach (var dev in targets.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var sec = ReadSector(dev, 512);
            if (sec == null) continue;
            foreach (var d in yara.ScanBytes(sec, dev, "BootSector"))
                yield return d with { Name = "BootSector." + d.Name, Severity = Severity.Critical };
        }
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string lpFileName, uint dwDesiredAccess, uint dwShareMode, IntPtr lpSecurityAttributes, uint dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);
}
