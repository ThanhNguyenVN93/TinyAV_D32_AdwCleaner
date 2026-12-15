namespace TinyAV.Core.Yara;

/// <summary>Aho-Corasick trên byte, có failure link + output link (không dựng DFA đầy đủ để tiết kiệm RAM). Root dùng bảng dày đặc.</summary>
internal sealed class AhoCorasick
{
    private readonly int[] _fc, _ns, _fail, _term, _out; private readonly byte[] _by;
    private readonly int[] _root = new int[256];
    private readonly bool _ic;
    private readonly int _patCount; private readonly int[] _lens;
    private static readonly byte[] Lower = MakeLower();

    private static byte[] MakeLower() { var t = new byte[256]; for (int i = 0; i < 256; i++) t[i] = (byte)(i >= 'A' && i <= 'Z' ? i + 32 : i); return t; }

    public AhoCorasick(IReadOnlyList<byte[]> patterns, bool ignoreCase)
    {
        _ic = ignoreCase; _patCount = patterns.Count; _lens = patterns.Select(p => p.Length).ToArray();
        int cap = 1; foreach (var p in patterns) cap += p.Length;
        _fc = new int[cap]; _ns = new int[cap]; _by = new byte[cap]; _fail = new int[cap]; _term = new int[cap]; _out = new int[cap];
        for (int i = 0; i < cap; i++) { _fc[i] = -1; _ns[i] = -1; _term[i] = -1; _out[i] = -1; }
        int nodes = 1;
        for (int pi = 0; pi < patterns.Count; pi++)
        {
            int cur = 0;
            foreach (var raw in patterns[pi])
            {
                byte b = ignoreCase ? Lower[raw] : raw;
                int ch = Child(cur, b);
                if (ch < 0) { ch = nodes++; _by[ch] = b; _ns[ch] = _fc[cur]; _fc[cur] = ch; }
                cur = ch;
            }
            if (cur != 0 && _term[cur] < 0) _term[cur] = pi;
        }
        // BFS tính failure/out link
        var q = new Queue<int>();
        for (int c = _fc[0]; c >= 0; c = _ns[c]) { _fail[c] = 0; q.Enqueue(c); }
        while (q.Count > 0)
        {
            int u = q.Dequeue();
            for (int v = _fc[u]; v >= 0; v = _ns[v])
            {
                byte b = _by[v]; int f = _fail[u];
                while (f != 0 && Child(f, b) < 0) f = _fail[f];
                int t = Child(f, b); _fail[v] = (t >= 0 && t != v) ? t : 0;
                int fv = _fail[v];
                _out[v] = _term[fv] >= 0 ? fv : _out[fv];
                q.Enqueue(v);
            }
        }
        for (int i = 0; i < 256; i++) { int c = Child(0, (byte)i); _root[i] = c < 0 ? 0 : c; }
    }

    private int Child(int node, byte b) { for (int c = _fc[node]; c >= 0; c = _ns[c]) if (_by[c] == b) return c; return -1; }

    /// <summary>Ghi offset bắt đầu của mỗi lần khớp vào hits[patternId] (tối đa cap/pattern).</summary>
    public void Search(byte[] data, List<int>?[] hits, int cap)
    {
        int s = 0;
        for (int i = 0; i < data.Length; i++)
        {
            byte b = data[i]; if (_ic) b = Lower[b];
            if (s == 0) s = _root[b];
            else
            {
                int nx;
                while (true)
                {
                    nx = Child(s, b);
                    if (nx >= 0) break;
                    s = _fail[s];
                    if (s == 0) { nx = _root[b]; break; }
                }
                s = nx;
            }
            for (int n = _term[s] >= 0 ? s : _out[s]; n > 0; n = _out[n])
            {
                int pid = _term[n]; var l = hits[pid] ??= new List<int>(4);
                if (l.Count < cap) l.Add(i - _lens[pid] + 1);
            }
        }
    }
}
