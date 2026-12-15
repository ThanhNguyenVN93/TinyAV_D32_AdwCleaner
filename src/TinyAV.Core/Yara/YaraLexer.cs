using System.Text;

namespace TinyAV.Core.Yara;

internal enum T { Id, StrId, Count, Num, Str, Hex, Rx, P, End }

internal sealed class Tok
{
    public T Type; public string Text = ""; public long Num; public string Flags = ""; public int Pos, EndPos;
    public override string ToString() => Type + ":" + Text;
}

public sealed class YaraUnsupportedException : Exception { public YaraUnsupportedException(string m) : base(m) { } }

internal static class YaraLexer
{
    public static List<Tok> Lex(string s)
    {
        var r = new List<Tok>(); int i = 0;
        while (true)
        {
            while (i < s.Length)
            {
                if (char.IsWhiteSpace(s[i])) i++;
                else if (s[i] == '/' && i + 1 < s.Length && s[i + 1] == '/') { while (i < s.Length && s[i] != '\n') i++; }
                else if (s[i] == '/' && i + 1 < s.Length && s[i + 1] == '*') { int e = s.IndexOf("*/", i + 2, StringComparison.Ordinal); i = e < 0 ? s.Length : e + 2; }
                else break;
            }
            if (i >= s.Length) break;
            int st0 = i;
            char c = s[i];
            bool afterStrEq = r.Count >= 2 && r[r.Count - 1].Type == T.P && r[r.Count - 1].Text == "=" && r[r.Count - 2].Type == T.StrId;
            if (char.IsLetter(c) || c == '_')
            {
                int st = i; while (i < s.Length && (char.IsLetterOrDigit(s[i]) || s[i] == '_')) i++;
                r.Add(new Tok { Type = T.Id, Text = s.Substring(st, i - st) });
            }
            else if (c == '$' || c == '#' || c == '@' || c == '!')
            {
                int st = i; i++; while (i < s.Length && (char.IsLetterOrDigit(s[i]) || s[i] == '_')) i++;
                var txt = s.Substring(st, i - st);
                r.Add(new Tok { Type = c == '$' ? T.StrId : c == '#' ? T.Count : T.Id, Text = txt });
            }
            else if (char.IsDigit(c))
            {
                int st = i; long v;
                if (c == '0' && i + 1 < s.Length && (s[i + 1] == 'x' || s[i + 1] == 'X'))
                { i += 2; int hs = i; while (i < s.Length && Uri.IsHexDigit(s[i])) i++; v = Convert.ToInt64(s.Substring(hs, i - hs), 16); }
                else { while (i < s.Length && char.IsDigit(s[i])) i++; v = long.Parse(s.Substring(st, i - st)); }
                if (i + 1 < s.Length && s[i + 1] == 'B' && (s[i] == 'K' || s[i] == 'M')) { v *= s[i] == 'K' ? 1024L : 1024L * 1024; i += 2; }
                r.Add(new Tok { Type = T.Num, Num = v, Text = s.Substring(st, i - st) });
            }
            else if (c == '"')
            {
                var sb = new StringBuilder(); i++;
                while (i < s.Length && s[i] != '"')
                {
                    if (s[i] == '\\' && i + 1 < s.Length)
                    {
                        i++;
                        switch (s[i])
                        {
                            case 'n': sb.Append('\n'); break; case 't': sb.Append('\t'); break; case 'r': sb.Append('\r'); break;
                            case '0': sb.Append('\0'); break;
                            case 'x' when i + 2 < s.Length && Uri.IsHexDigit(s[i + 1]) && Uri.IsHexDigit(s[i + 2]):
                                sb.Append((char)Convert.ToInt32(s.Substring(i + 1, 2), 16)); i += 2; break;
                            default: sb.Append(s[i]); break;
                        }
                        i++;
                    }
                    else sb.Append(s[i++]);
                }
                if (i >= s.Length) throw new YaraUnsupportedException("chuỗi không đóng");
                i++; r.Add(new Tok { Type = T.Str, Text = sb.ToString() });
            }
            else if (c == '{' && afterStrEq)
            {
                int e = s.IndexOf('}', i); if (e < 0) throw new YaraUnsupportedException("hex không đóng");
                r.Add(new Tok { Type = T.Hex, Text = s.Substring(i + 1, e - i - 1) }); i = e + 1;
            }
            else if (c == '/' && afterStrEq)
            {
                int st = ++i; while (i < s.Length && !(s[i] == '/' && s[i - 1] != '\\')) i++;
                if (i >= s.Length) throw new YaraUnsupportedException("regex không đóng");
                var pat = s.Substring(st, i - st); i++;
                int fs = i; while (i < s.Length && (s[i] == 'i' || s[i] == 's')) i++;
                r.Add(new Tok { Type = T.Rx, Text = pat, Flags = s.Substring(fs, i - fs) });
            }
            else
            {
                string two = i + 1 < s.Length ? s.Substring(i, 2) : "";
                if (two is "==" or "!=" or "<=" or ">=" or "<<" or ">>" or "..") { r.Add(new Tok { Type = T.P, Text = two }); i += 2; }
                else { r.Add(new Tok { Type = T.P, Text = c.ToString() }); i++; }
            }
            { var last = r[r.Count - 1]; last.Pos = st0; last.EndPos = i; }
        }
        r.Add(new Tok { Type = T.End });
        return r;
    }
}
