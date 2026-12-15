using System.Text;

namespace TinyAV.Core.Scanners;

public sealed record LnkInfo(string? Target, string? Arguments, string? RelativePath);

/// <summary>Parser tối giản cho Windows Shell Link (.lnk, MS-SHLLINK): lấy target + arguments.</summary>
public static class LnkParser
{
    public static LnkInfo? Parse(string path)
    {
        try { return Parse(File.ReadAllBytes(path)); } catch { return null; }
    }

    public static LnkInfo? Parse(byte[] d)
    {
        if (d.Length < 0x4C || BitConverter.ToUInt32(d, 0) != 0x4C) return null;
        uint flags = BitConverter.ToUInt32(d, 0x14);
        bool hasIdList = (flags & 1) != 0, hasInfo = (flags & 2) != 0, hasName = (flags & 4) != 0,
             hasRel = (flags & 8) != 0, hasWd = (flags & 0x10) != 0, hasArgs = (flags & 0x20) != 0,
             unicode = (flags & 0x80) != 0;
        int pos = 0x4C;
        if (hasIdList) pos += 2 + BitConverter.ToUInt16(d, pos);
        string? target = null;
        if (hasInfo)
        {
            int start = pos;
            uint size = BitConverter.ToUInt32(d, pos);
            uint infoFlags = BitConverter.ToUInt32(d, pos + 8);
            if ((infoFlags & 1) != 0)
            {
                int off = (int)BitConverter.ToUInt32(d, pos + 0x10);
                target = ReadAnsi(d, start + off);
            }
            pos = start + (int)size;
        }
        string? ReadStr()
        {
            if (pos + 2 > d.Length) return null;
            int n = BitConverter.ToUInt16(d, pos); pos += 2;
            int bytes = unicode ? n * 2 : n;
            if (pos + bytes > d.Length) return null;
            var s = (unicode ? Encoding.Unicode : Encoding.Default).GetString(d, pos, bytes);
            pos += bytes; return s;
        }
        if (hasName) ReadStr();
        string? rel = hasRel ? ReadStr() : null;
        if (hasWd) ReadStr();
        string? args = hasArgs ? ReadStr() : null;
        return new LnkInfo(target, args, rel);
    }

    private static string ReadAnsi(byte[] d, int off)
    {
        int e = off; while (e < d.Length && d[e] != 0) e++;
        return Encoding.Default.GetString(d, off, e - off);
    }

    private static readonly string[] Interpreters = { "cmd.exe", "powershell", "pwsh", "wscript", "cscript", "mshta", "rundll32", "regsvr32" };
    // "/c" riêng lẻ KHÔNG đủ nghi vấn (vd shortcut "cmd /c ipconfig /flushdns" của chính người dùng); chỉ tính khi chạy kèm file thực thi/script.
    private static readonly System.Text.RegularExpressions.Regex RunsFile = new(@"\.(exe|scr|vbs|vbe|bat|cmd|js|jse|wsf|hta|ps1|com|pif)\b", System.Text.RegularExpressions.RegexOptions.IgnoreCase);
    private static readonly string[] Suspicious = { "-enc", "-encodedcommand", "-w hidden", "-windowstyle hidden", "curl", "invoke-expression", "iex", "downloadstring", "bitsadmin", "http://", "https://", "-nop", "-ep bypass" };

    public static bool IsMalicious(LnkInfo info, out string reason)
    {
        var tgt = (info.Target ?? info.RelativePath ?? "").ToLowerInvariant();
        var args = (info.Arguments ?? "").ToLowerInvariant();
        reason = "";
        if (!Interpreters.Any(tgt.Contains)) return false;
        var hit = Suspicious.FirstOrDefault(args.Contains);
        if (hit == null && args.Contains("/c") && RunsFile.IsMatch(args)) hit = "/c <file thực thi>";
        if (hit == null) return false;
        reason = $"LNK chạy {Path.GetFileName(tgt)} với tham số nghi vấn '{hit}'";
        return true;
    }
}
