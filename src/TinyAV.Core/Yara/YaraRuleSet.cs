using System.Text;
using System.Text.RegularExpressions;

namespace TinyAV.Core.Yara;

public sealed record YaraMatch(string Rule, string? Description, int Score);

internal sealed class FileCtx
{
    public byte[] Data = Array.Empty<byte>();
    private string? _text;
    public string Text => _text ??= Encoding.GetEncoding(28591).GetString(Data);
    public readonly Dictionary<StringDef, List<int>> Cache = new();
    public List<int>?[]? Cs, Ci;
    private static bool Word(byte b) => (b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') || b == '_';

    private List<int> Variant(List<int>?[] hits, int id, int plen, int unit, bool fullword)
    {
        var l = id >= 0 ? hits[id] : null; if (l == null) return new List<int>();
        if (!fullword) return l;
        return l.Where(p => !(p - unit >= 0 && Word(Data[p - unit])) && !(p + plen < Data.Length && Word(Data[p + plen]))).ToList();
    }

    public List<int> Matches(StringDef d)
    {
        if (Cache.TryGetValue(d, out var l)) return l;
        if (d.Slow || Cs == null) l = d.Find(Text);
        else if (d.Text != null)
        {
            var hits = d.NoCase ? Ci! : Cs;
            var a = Variant(hits, d.AsciiId, d.Text.Length, 1, d.Fullword);
            var w = Variant(hits, d.WideId, d.Text.Length * 2, 2, d.Fullword);
            l = w.Count == 0 ? a : a.Count == 0 ? w : a.Concat(w).OrderBy(x => x).ToList();
        }
        else if (d.AnchorId >= 0 && Cs[d.AnchorId] == null) l = new List<int>();
        else l = d.Find(Text);
        return Cache[d] = l;
    }
}

internal delegate object? Ev(FileCtx c);

internal sealed class YaraRule
{
    public string Name = ""; public string Source = ""; public string? Description; public int Score = 50;
    public List<StringDef> Strings = new(); public Ev Condition = _ => false;
}

/// <summary>
/// Engine YARA thuần C# (không cần libyara): hỗ trợ text/hex/regex strings (nocase, wide, ascii, fullword),
/// điều kiện boolean/so sánh/số học, filesize, uintXX(), at/in, "N of (..)/them", #count.
/// Rule dùng tính năng chưa hỗ trợ (import module, for, xor, base64...) bị BỎ QUA và ghi lý do vào Skipped.
/// </summary>
public sealed class YaraRuleSet
{
    internal readonly List<YaraRule> Rules = new();
    public int Loaded => Rules.Count;
    public readonly List<string> Skipped = new();
    public const int MaxScanBytes = 10 * 1024 * 1024;

    public static YaraRuleSet LoadFile(string path) => LoadText(File.ReadAllText(path, Encoding.UTF8));

    public static YaraRuleSet LoadText(string text)
    {
        var set = new YaraRuleSet();
        List<Tok> toks;
        try { toks = YaraLexer.Lex(text); }
        catch (Exception e) { set.Skipped.Add("lexer: " + e.Message); return set; }
        int p = 0;
        while (toks[p].Type != T.End)
        {
            var t = toks[p];
            if (t.Type == T.Id && (t.Text == "import" || t.Text == "include")) { p += 2; continue; }
            bool global = false; int ruleStartTok = p;
            while (toks[p].Type == T.Id && (toks[p].Text == "private" || toks[p].Text == "global")) { global |= toks[p].Text == "global"; p++; }
            if (toks[p].Type == T.Id && toks[p].Text == "rule")
            {
                string name = toks[p + 1].Text; p += 2;
                int start = p;
                // tìm '{' mở, rồi khớp '}' theo độ sâu
                while (toks[p].Type != T.End && !(toks[p].Type == T.P && toks[p].Text == "{")) p++;
                int bodyStart = p, depth = 0;
                for (; toks[p].Type != T.End; p++)
                {
                    if (toks[p].Type == T.P && toks[p].Text == "{") depth++;
                    else if (toks[p].Type == T.P && toks[p].Text == "}" && --depth == 0) { p++; break; }
                }
                try
                {
                    if (global) throw new YaraUnsupportedException("global rule");
                    { var rr = new RuleParser(toks, bodyStart + 1, p - 1, name).Parse(); rr.Source = text.Substring(toks[ruleStartTok].Pos, toks[p - 1].EndPos - toks[ruleStartTok].Pos); set.Rules.Add(rr); }
                }
                catch (Exception e) when (e is YaraUnsupportedException or ArgumentException or FormatException or InvalidOperationException or ArgumentOutOfRangeException or OverflowException)
                { set.Skipped.Add($"{name}: {e.Message}"); }
                continue;
            }
            p++;
        }
        return set;
    }

    public IEnumerable<string> RuleNames => Rules.Select(r => r.Name);

    /// <summary>Xuất lại mã nguồn các rule đã load, trừ những rule trong exclude (dùng cho bước validate false-positive).</summary>
    public string Export(ISet<string>? exclude = null) =>
        string.Join("\n\n", Rules.Where(r => exclude == null || !exclude.Contains(r.Name)).Select(r => r.Source));

    private AhoCorasick? _cs, _ci; private int _csN, _ciN; private bool _built; private readonly object _lock = new();

    private void EnsureBuilt()
    {
        if (_built) return;
        lock (_lock)
        {
            if (_built) return;
            var csPats = new List<byte[]>(); var ciPats = new List<byte[]>();
            var csIdx = new Dictionary<string, int>(); var ciIdx = new Dictionary<string, int>();
            int Add(byte[] pat, bool ci)
            {
                var key = Convert.ToBase64String(ci ? pat.Select(x => (byte)(x >= 'A' && x <= 'Z' ? x + 32 : x)).ToArray() : pat);
                var (idx, list) = ci ? (ciIdx, ciPats) : (csIdx, csPats);
                if (!idx.TryGetValue(key, out var id)) { id = list.Count; list.Add(pat); idx[key] = id; }
                return id;
            }
            foreach (var r in Rules)
                foreach (var d in r.Strings)
                {
                    if (d.Text != null)
                    {
                        var a = d.AsciiPattern(); var w = d.WidePattern();
                        if (a == null && w == null) { d.Slow = true; continue; }
                        if (a != null) d.AsciiId = Add(a, d.NoCase);
                        if (w != null) d.WideId = Add(w, d.NoCase);
                    }
                    else if (d.HexSource != null)
                    {
                        var anc = StringDef.HexAnchor(d.HexSource);
                        if (anc != null) d.AnchorId = Add(anc, false);
                    }
                }
            _csN = csPats.Count; _ciN = ciPats.Count;
            _cs = csPats.Count > 0 ? new AhoCorasick(csPats, false) : null;
            _ci = ciPats.Count > 0 ? new AhoCorasick(ciPats, true) : null;
            _built = true;
        }
    }

    public List<YaraMatch> Scan(byte[] data, Action<string, long>? profile = null)
    {
        EnsureBuilt();
        var ctx = new FileCtx { Data = data, Cs = new List<int>?[_csN], Ci = new List<int>?[_ciN] };
        _cs?.Search(data, ctx.Cs, 5000); _ci?.Search(data, ctx.Ci, 5000);
        var res = new List<YaraMatch>();
        foreach (var r in Rules)
        {
            long t0 = profile != null ? System.Diagnostics.Stopwatch.GetTimestamp() : 0;
            try { if (Truth(r.Condition(ctx))) res.Add(new YaraMatch(r.Name, r.Description, r.Score)); }
            catch (RegexMatchTimeoutException) { }
            profile?.Invoke(r.Name, System.Diagnostics.Stopwatch.GetTimestamp() - t0);
        }
        return res;
    }

    public List<YaraMatch> ScanFile(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        int n = (int)Math.Min(fs.Length, MaxScanBytes);
        var buf = new byte[n]; int off = 0;
        while (off < n) { int k = fs.Read(buf, off, n - off); if (k <= 0) break; off += k; }
        return Scan(buf);
    }

    internal static bool Truth(object? o) => o switch { bool b => b, long l => l != 0, _ => false };

    // -------------------------------------------------------------------------------
    private sealed class RuleParser
    {
        private readonly List<Tok> _t; private int _p; private readonly int _end; private readonly string _name;
        private readonly YaraRule _rule = new();
        public RuleParser(List<Tok> t, int start, int end, string name) { _t = t; _p = start; _end = end; _name = name; _rule.Name = name; }

        private Tok Cur => _p < _end ? _t[_p] : new Tok { Type = T.End };
        private bool IsP(string s) => Cur.Type == T.P && Cur.Text == s;
        private bool IsId(string s) => Cur.Type == T.Id && Cur.Text == s;
        private void Expect(string s) { if (!IsP(s)) throw new YaraUnsupportedException($"cần '{s}' nhưng gặp '{Cur.Text}'"); _p++; }

        public YaraRule Parse()
        {
            // tags: sau tên rule đã bị cắt; body bắt đầu ngay sau '{'
            while (_p < _end)
            {
                if (Cur.Type == T.Id && _p + 1 < _end && _t[_p + 1].Type == T.P && _t[_p + 1].Text == ":" && (Cur.Text is "meta" or "strings" or "condition"))
                {
                    var sec = Cur.Text; _p += 2;
                    if (sec == "meta") ParseMeta(); else if (sec == "strings") ParseStrings(); else { _rule.Condition = ParseConditionTop(); return _rule; }
                }
                else _p++;
            }
            throw new YaraUnsupportedException("thiếu condition");
        }

        private bool AtSectionStart() => Cur.Type == T.Id && _p + 1 < _end && _t[_p + 1].Type == T.P && _t[_p + 1].Text == ":" && Cur.Text is "meta" or "strings" or "condition";

        private void ParseMeta()
        {
            while (_p < _end && !AtSectionStart())
            {
                if (Cur.Type == T.Id && _p + 2 < _end && _t[_p + 1].Text == "=")
                {
                    var key = Cur.Text; var v = _t[_p + 2];
                    if (key == "description" && v.Type == T.Str) _rule.Description = v.Text;
                    if (key == "score" && v.Type == T.Num) _rule.Score = (int)v.Num;
                    _p += 3;
                }
                else _p++;
            }
        }

        private void ParseStrings()
        {
            while (_p < _end && !AtSectionStart())
            {
                if (Cur.Type != T.StrId) throw new YaraUnsupportedException("strings: cần $id");
                var d = new StringDef { Id = Cur.Text }; _p++; Expect("=");
                var v = Cur; _p++;
                if (v.Type == T.Str) d.Text = v.Text;
                else if (v.Type == T.Hex) { d.Rx = StringDef.HexToRegex(v.Text); d.HexSource = v.Text; }
                else if (v.Type == T.Rx) { /* tạo sau khi biết modifiers */ d.Text = null; _pendingRx = v; }
                else throw new YaraUnsupportedException("strings: giá trị lạ");
                while (Cur.Type == T.Id && Cur.Text is "nocase" or "wide" or "ascii" or "fullword" or "private" or "xor" or "base64" or "base64wide")
                {
                    switch (Cur.Text)
                    {
                        case "nocase": d.NoCase = true; break; case "wide": d.Wide = true; break;
                        case "ascii": d.Ascii = true; break; case "fullword": d.Fullword = true; break;
                        case "private": break;
                        default: throw new YaraUnsupportedException("modifier " + Cur.Text);
                    }
                    _p++;
                }
                if (_pendingRx != null)
                {
                    if (d.Wide) throw new YaraUnsupportedException("regex wide");
                    var o = RegexOptions.CultureInvariant; if (_pendingRx.Flags.Contains("i") || d.NoCase) o |= RegexOptions.IgnoreCase; if (_pendingRx.Flags.Contains("s")) o |= RegexOptions.Singleline;
                    d.Rx = new Regex(_pendingRx.Text, o, TimeSpan.FromSeconds(2)); _pendingRx = null;
                }
                if (d.Rx != null && d.Wide) throw new YaraUnsupportedException("hex/regex wide");
                if (d.Text == null && d.Rx == null) throw new YaraUnsupportedException("string rỗng");
                _rule.Strings.Add(d);
            }
        }
        private Tok? _pendingRx;

        private StringDef Def(string id)
        {
            if (id == "$") throw new YaraUnsupportedException("anonymous string");
            return _rule.Strings.FirstOrDefault(s => s.Id == id) ?? throw new YaraUnsupportedException("string không tồn tại " + id);
        }

        // ------------------- condition -------------------
        private Ev ParseConditionTop()
        {
            var e = ParseOr();
            if (_p < _end) throw new YaraUnsupportedException("thừa token trong condition: " + Cur.Text);
            return e;
        }

        private Ev ParseOr()
        {
            var l = ParseAnd();
            while (IsId("or")) { _p++; var a = l; var r = ParseAnd(); l = c => Truth(a(c)) || Truth(r(c)); }
            return l;
        }
        private Ev ParseAnd()
        {
            var l = ParseNot();
            while (IsId("and")) { _p++; var a = l; var r = ParseNot(); l = c => Truth(a(c)) && Truth(r(c)); }
            return l;
        }
        private Ev ParseNot()
        {
            if (IsId("not")) { _p++; var e = ParseNot(); return c => !Truth(e(c)); }
            return ParseCmp();
        }
        private Ev ParseCmp()
        {
            var l = ParseBitOr();
            while (Cur.Type == T.P && Cur.Text is "==" or "!=" or "<" or ">" or "<=" or ">=")
            {
                var op = Cur.Text; _p++; var a = l; var r = ParseBitOr();
                l = c =>
                {
                    var x = a(c); var y = r(c);
                    if (x == null || y == null) return false;
                    long lx = ToL(x), ly = ToL(y);
                    return op switch { "==" => lx == ly, "!=" => lx != ly, "<" => lx < ly, ">" => lx > ly, "<=" => lx <= ly, _ => lx >= ly };
                };
            }
            return l;
        }
        private static long ToL(object o) => o is bool b ? (b ? 1 : 0) : (long)o;

        private Ev Bin(Func<Ev> next, params string[] ops)
        {
            var l = next();
            while (Cur.Type == T.P && ops.Contains(Cur.Text) && !(Cur.Text == "|" && false))
            {
                var op = Cur.Text; _p++; var a = l; var r = next();
                l = c =>
                {
                    var x = a(c); var y = r(c); if (x == null || y == null) return null;
                    long p = ToL(x), q = ToL(y);
                    switch (op)
                    {
                        case "|": return p | q; case "^": return p ^ q; case "&": return p & q;
                        case "<<": return p << (int)q; case ">>": return p >> (int)q;
                        case "+": return p + q; case "-": return p - q; case "*": return p * q;
                        case "\\": return q == 0 ? null : (object)(p / q); case "%": return q == 0 ? null : (object)(p % q);
                    }
                    return null;
                };
            }
            return l;
        }
        private Ev ParseBitOr() => Bin(ParseBitXor, "|");
        private Ev ParseBitXor() => Bin(ParseBitAnd, "^");
        private Ev ParseBitAnd() => Bin(ParseShift, "&");
        private Ev ParseShift() => Bin(ParseAdd, "<<", ">>");
        private Ev ParseAdd() => Bin(ParseMul, "+", "-");
        private Ev ParseMul() => Bin(ParseUnary, "*", "\\", "%");

        private Ev ParseUnary()
        {
            if (IsP("-")) { _p++; var e = ParseUnary(); return c => { var v = e(c); return v == null ? null : (object)(-ToL(v)); }; }
            if (IsP("~")) { _p++; var e = ParseUnary(); return c => { var v = e(c); return v == null ? null : (object)(~ToL(v)); }; }
            return ParsePrimary();
        }

        private Ev ParsePrimary()
        {
            var t = Cur;
            if (t.Type == T.Num) { _p++; long v = t.Num; if (IsId("of")) return FinishOf((m, tot) => m >= v); return _ => v; }
            if (t.Type == T.P && t.Text == "(")
            {
                _p++; var e = ParseOr(); Expect(")"); return e;
            }
            if (t.Type == T.Count) { _p++; var d = Def("$" + t.Text.Substring(1)); return c => (long)c.Matches(d).Count; }
            if (t.Type == T.StrId)
            {
                _p++;
                var d = Def(t.Text);
                if (IsId("at")) { _p++; var off = ParseAdd(); return c => { var o = off(c); return o != null && c.Matches(d).Contains((int)ToL(o)); }; }
                if (IsId("in")) { _p++; Expect("("); var lo = ParseAdd(); Expect(".."); var hi = ParseAdd(); Expect(")"); return c => { var a = lo(c); var b = hi(c); return a != null && b != null && c.Matches(d).Any(x => x >= ToL(a) && x <= ToL(b)); }; }
                return c => c.Matches(d).Count > 0;
            }
            if (t.Type == T.Id)
            {
                switch (t.Text)
                {
                    case "true": _p++; return _ => true;
                    case "false": _p++; return _ => false;
                    case "filesize": _p++; return c => (long)c.Data.Length;
                    case "entrypoint": throw new YaraUnsupportedException("entrypoint");
                    case "any": case "all": case "none": return ParseOf();
                }
                if (t.Text.StartsWith("uint") || t.Text.StartsWith("int"))
                {
                    bool signed = t.Text.StartsWith("int"); string rest = t.Text.Substring(signed ? 3 : 4);
                    bool be = rest.EndsWith("be"); if (be) rest = rest.Substring(0, rest.Length - 2);
                    if (rest is "8" or "16" or "32") { _p++; Expect("("); var off = ParseOr(); Expect(")"); int sz = int.Parse(rest) / 8; return c => ReadInt(c.Data, off(c), sz, be, signed); }
                }
                throw new YaraUnsupportedException("identifier không hỗ trợ: " + t.Text);
            }
            throw new YaraUnsupportedException("token không hỗ trợ: " + t.Text);
        }

        private static object? ReadInt(byte[] d, object? offObj, int sz, bool be, bool signed)
        {
            if (offObj == null) return null; long off = ToL(offObj);
            if (off < 0 || off + sz > d.Length) return null;
            long v = 0;
            for (int i = 0; i < sz; i++) { int b = d[off + (be ? i : sz - 1 - i)]; v = (v << 8) | (uint)b; }
            if (signed) { int bits = sz * 8; if ((v & (1L << (bits - 1))) != 0) v -= 1L << bits; }
            return v;
        }

        private Ev ParseOf()
        {
            // quantifier: any | all | none | <num> ; sau đó "of" (them | (set))
            Func<int, int, bool> q; var t = Cur; _p++;
            switch (t.Text) { case "any": q = (m, n) => m >= 1; break; case "all": q = (m, n) => m == n && n > 0; break; default: q = (m, n) => m == 0; break; }
            return FinishOf(q);
        }

        private Ev FinishOf(Func<int, int, bool> q)
        {
            if (!IsId("of")) throw new YaraUnsupportedException("cần 'of'");
            _p++;
            var set = new List<StringDef>();
            if (IsId("them")) { _p++; set.AddRange(_rule.Strings); }
            else
            {
                Expect("(");
                while (true)
                {
                    if (Cur.Type != T.StrId) throw new YaraUnsupportedException("of: set không hỗ trợ");
                    var id = Cur.Text; _p++;
                    if (IsP("*")) { _p++; set.AddRange(_rule.Strings.Where(s => s.Id.StartsWith(id))); } else set.Add(Def(id));
                    if (IsP(",")) { _p++; continue; }
                    break;
                }
                Expect(")");
            }
            if (set.Count == 0) throw new YaraUnsupportedException("of: set rỗng");
            var arr = set.ToArray();
            return c =>
            {
                int m = 0;
                for (int i = 0; i < arr.Length; i++)
                    if (c.Matches(arr[i]).Count > 0) m++;
                return q(m, arr.Length);
            };
        }
    }
}
