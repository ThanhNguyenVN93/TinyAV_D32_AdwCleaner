using System.Text;
using System.Text.RegularExpressions;

namespace TinyAV.Core.Yara;

internal sealed class StringDef
{
    public string Id = "";
    public string? Text; public Regex? Rx;
    public bool NoCase, Wide, Ascii = true, Fullword;
    private string? _wideText;
    // Aho-Corasick: id trong automaton (CS hoặc CI tùy NoCase); anchor luôn ở automaton CS.
    public int AsciiId = -1, WideId = -1, AnchorId = -1; public bool Slow;
    public string? HexSource;

    private static bool IsLatin1(string s) { foreach (var c in s) if (c > 255) return false; return true; }
    private static byte[] L1(string s) { var b = new byte[s.Length]; for (int i = 0; i < s.Length; i++) b[i] = (byte)s[i]; return b; }

    public byte[]? AsciiPattern() => Text != null && Text.Length > 0 && IsLatin1(Text) && (Ascii || !Wide) ? L1(Text) : null;
    public byte[]? WidePattern()
    {
        if (Text == null || !Wide || Text.Length == 0 || !IsLatin1(Text)) return null;
        var b = new byte[Text.Length * 2]; for (int i = 0; i < Text.Length; i++) b[2 * i] = (byte)Text[i]; return b;
    }

    /// <summary>Literal dài nhất trong hex (không có alternation) để làm mỏ neo lọc trước khi chạy regex.</summary>
    public static byte[]? HexAnchor(string hex)
    {
        if (hex.IndexOf('(') >= 0 || hex.IndexOf('|') >= 0) return null;
        var runs = new List<List<byte>>(); var cur = new List<byte>(); int i = 0;
        void Flush() { if (cur.Count > 0) { runs.Add(cur); cur = new List<byte>(); } }
        while (i < hex.Length)
        {
            char c = hex[i];
            if (char.IsWhiteSpace(c)) { i++; continue; }
            if (c == '[') { Flush(); int e = hex.IndexOf(']', i); if (e < 0) return null; i = e + 1; continue; }
            if (i + 1 >= hex.Length) return null;
            char a = c, b = hex[i + 1]; i += 2;
            if (a == '?' || b == '?') Flush(); else cur.Add((byte)Convert.ToInt32(a.ToString() + b, 16));
        }
        Flush();
        var best = runs.OrderByDescending(r => r.Count).FirstOrDefault();
        return best != null && best.Count >= 3 ? best.ToArray() : null;
    }

    public static Regex HexToRegex(string hex)
    {
        var sb = new StringBuilder(); int i = 0;
        while (i < hex.Length)
        {
            char c = hex[i];
            if (char.IsWhiteSpace(c)) { i++; continue; }
            if (c == '(') { sb.Append("(?:"); i++; continue; }
            if (c == ')') { sb.Append(')'); i++; continue; }
            if (c == '|') { sb.Append('|'); i++; continue; }
            if (c == '~') throw new YaraUnsupportedException("hex NOT (~)");
            if (c == '[')
            {
                int e = hex.IndexOf(']', i); if (e < 0) throw new YaraUnsupportedException("jump lỗi");
                var j = hex.Substring(i + 1, e - i - 1).Trim(); i = e + 1;
                if (j == "-") sb.Append("[\\s\\S]*?");
                else if (j.IndexOf('-') >= 0) { var p = j.Split('-'); sb.Append($"[\\s\\S]{{{(p[0].Trim() == "" ? "0" : p[0].Trim())},{p[1].Trim()}}}?"); }
                else sb.Append($"[\\s\\S]{{{j}}}");
                continue;
            }
            if (i + 1 >= hex.Length) throw new YaraUnsupportedException("hex lẻ");
            char a = c, b = hex[i + 1]; i += 2;
            if (a == '?' && b == '?') sb.Append("[\\s\\S]");
            else if (b == '?') { int hi = Convert.ToInt32(a.ToString(), 16); sb.Append($"[\\x{hi:X}0-\\x{hi:X}F]"); }
            else if (a == '?') { int lo = Convert.ToInt32(b.ToString(), 16); sb.Append('['); for (int h = 0; h < 16; h++) sb.Append($"\\x{h * 16 + lo:X2}"); sb.Append(']'); }
            else sb.Append($"\\x{Convert.ToInt32(a.ToString() + b, 16):X2}");
        }
        return new Regex(sb.ToString(), RegexOptions.Singleline | RegexOptions.CultureInvariant, TimeSpan.FromSeconds(2));
    }

    private static bool WordCh(char c) => char.IsLetterOrDigit(c) || c == '_';

    public List<int> Find(string text)
    {
        var res = new List<int>();
        if (Rx != null)
        {
            try { foreach (Match m in Rx.Matches(text)) { res.Add(m.Index); if (res.Count >= 5000) break; } }
            catch (RegexMatchTimeoutException) { }
            return res;
        }
        var cmp = NoCase ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;
        void Search(string pat, int unit)
        {
            if (pat.Length == 0) return;
            int pos = 0;
            while (res.Count < 5000 && (pos = text.IndexOf(pat, pos, cmp)) >= 0)
            {
                bool ok = true;
                if (Fullword)
                {
                    if (pos - unit >= 0 && WordCh(text[pos - unit])) ok = false;
                    int after = pos + pat.Length;
                    if (after < text.Length && WordCh(text[after])) ok = false;
                }
                if (ok) res.Add(pos);
                pos++;
            }
        }
        if (Ascii || !Wide) Search(Text!, 1);
        if (Wide)
        {
            _wideText ??= string.Concat(Text!.Select(ch => ch.ToString() + "\0"));
            Search(_wideText, 2);
        }
        return res;
    }
}
