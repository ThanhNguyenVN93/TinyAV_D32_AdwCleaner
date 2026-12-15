using System.Text.Json;
using System.Text.RegularExpressions;

namespace TinyAV.Core.Scanners;

public sealed class WhitelistData
{
    public List<string> PathExclusions { get; set; } = new();
    public List<string> TrustedSigners { get; set; } = new() { "Microsoft Corporation", "Microsoft Windows", "Google LLC", "JetBrains s.r.o.", "Valve" };
    public List<string> Sha256 { get; set; } = new();
}

/// <summary>Path exclusions (wildcard * và **), trusted signers, hash whitelist. Lưu whitelist.json.</summary>
public sealed class WhitelistManager
{
    private readonly string? _file;
    private readonly List<Regex> _patterns = new();
    private readonly HashSet<string> _hashes;
    public WhitelistData Data { get; }

    public WhitelistManager(string? file = null)
    {
        _file = file;
        Data = file != null && File.Exists(file)
            ? JsonSerializer.Deserialize<WhitelistData>(File.ReadAllText(file)) ?? new()
            : new();
        _hashes = new(Data.Sha256.Select(h => h.ToLowerInvariant()));
        foreach (var p in Data.PathExclusions) _patterns.Add(Compile(p));
    }

    public static Regex Compile(string pattern)
    {
        var norm = pattern.Replace('/', '\\');
        var sb = new System.Text.StringBuilder("^");
        for (int i = 0; i < norm.Length; i++)
        {
            char c = norm[i];
            if (c == '*' && i + 1 < norm.Length && norm[i + 1] == '*') { sb.Append(".*"); i++; }
            else if (c == '*') sb.Append("[^\\\\]*");
            else if (c == '?') sb.Append("[^\\\\]");
            else sb.Append(Regex.Escape(c.ToString()));
        }
        return new Regex(sb.Append('$').ToString(), RegexOptions.IgnoreCase | RegexOptions.Compiled);
    }

    private static readonly string[] DevToolMarkers =
    {
        @"\windowsapps\", @"\git\usr\bin\", @"\git\bin\", @"\git\mingw64\bin\",
        @"\ms-playwright\", @"\.nuget\packages\", @"\programs\python\", @"\appdata\local\python\",
        @"\temp\costura\"
    };

    /// <summary>Đường dẫn toolchain dev phổ biến (chỉ bỏ qua Heuristic/Process không ký; vẫn quét Hash/YARA).</summary>
    public static bool IsKnownDevToolPath(string path)
    {
        var lower = path.Replace('/', '\\').ToLowerInvariant();
        foreach (var m in DevToolMarkers)
            if (lower.Contains(m)) return true;
        return false;
    }

    public bool IsPathExcluded(string path)
    {
        var p = path.Replace('/', '\\');
        foreach (var r in _patterns) if (r.IsMatch(p)) return true;
        return false;
    }

    public bool IsHashTrusted(string sha256Hex) => _hashes.Contains(sha256Hex.ToLowerInvariant());

    public bool IsSignerTrusted(string? signer) =>
        !string.IsNullOrEmpty(signer) && Data.TrustedSigners.Any(t => signer.Contains(t, StringComparison.OrdinalIgnoreCase));

    public void AddPath(string pattern) { if (!Data.PathExclusions.Contains(pattern, StringComparer.OrdinalIgnoreCase)) { Data.PathExclusions.Add(pattern); _patterns.Add(Compile(pattern)); Save(); } }

    public void RemovePath(string pattern)
    {
        Data.PathExclusions.RemoveAll(x => string.Equals(x, pattern, StringComparison.OrdinalIgnoreCase));
        _patterns.Clear();
        foreach (var p in Data.PathExclusions) _patterns.Add(Compile(p));
        Save();
    }

    public void AddHash(string sha256Hex)
    {
        var h = sha256Hex.ToLowerInvariant();
        if (_hashes.Add(h)) { Data.Sha256.Add(h); Save(); }
    }

    public void Save()
    {
        if (_file == null) return;
        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(_file))!);
        File.WriteAllText(_file, JsonSerializer.Serialize(Data, new JsonSerializerOptions { WriteIndented = true }));
    }
}
