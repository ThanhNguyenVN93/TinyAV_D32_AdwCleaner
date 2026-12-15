using Microsoft.Data.Sqlite;

namespace TinyAV.Core.Db;

public sealed record HashInfo(string Sha256, string? Family, string? Source, int Severity);

/// <summary>threat_hashes.sqlite + bloom.bin (Bloom check trên RAM trước, SQLite chỉ để xác nhận).</summary>
public sealed class ThreatDb : IDisposable
{
    private readonly SqliteConnection _conn;
    private readonly BloomFilter? _bloom;
    private readonly BloomFilter? _bloomMd5;
    private readonly object _lock = new(); // SqliteConnection không thread-safe; quét song song gọi Lookup từ nhiều luồng

    public ThreatDb(string sqlitePath, string? bloomPath = null, string? bloomMd5Path = null)
    {
        SqliteInit.Ensure();
        _conn = new SqliteConnection(new SqliteConnectionStringBuilder { DataSource = sqlitePath, Mode = SqliteOpenMode.ReadWriteCreate }.ToString());
        _conn.Open();
        Exec("CREATE TABLE IF NOT EXISTS hashes_md5 (md5 TEXT NOT NULL, size INTEGER NOT NULL, family TEXT, source TEXT, PRIMARY KEY (md5, size)) WITHOUT ROWID");
        Exec("CREATE TABLE IF NOT EXISTS hashes (sha256 TEXT PRIMARY KEY, family TEXT, source TEXT, severity INTEGER DEFAULT 2) WITHOUT ROWID");
        if (bloomPath != null && File.Exists(bloomPath)) _bloom = BloomFilter.Load(bloomPath);
        bloomMd5Path ??= bloomPath != null ? Path.Combine(Path.GetDirectoryName(bloomPath) ?? "", "bloom_md5.bin") : null;
        if (bloomMd5Path != null && File.Exists(bloomMd5Path)) _bloomMd5 = BloomFilter.Load(bloomMd5Path);
    }

    private void Exec(string sql) { using var c = _conn.CreateCommand(); c.CommandText = sql; c.ExecuteNonQuery(); }

    public void Insert(string sha256, string? family, string? source, int severity = 2)
    {
        lock (_lock) {
        using var c = _conn.CreateCommand();
        c.CommandText = "INSERT OR REPLACE INTO hashes VALUES ($h,$f,$s,$v)";
        c.Parameters.AddWithValue("$h", sha256.ToLowerInvariant());
        c.Parameters.AddWithValue("$f", (object?)family ?? DBNull.Value);
        c.Parameters.AddWithValue("$s", (object?)source ?? DBNull.Value);
        c.Parameters.AddWithValue("$v", severity);
        c.ExecuteNonQuery();
        }
    }

    /// <summary>Chèn hàng loạt trong 1 transaction (nhanh gấp trăm lần Insert đơn lẻ).</summary>
    public void InsertMany(IEnumerable<(string Sha256, string? Family, string? Source)> rows, int severity = 2)
    {
        using var tx = _conn.BeginTransaction();
        using var c = _conn.CreateCommand();
        c.Transaction = tx;
        c.CommandText = "INSERT OR REPLACE INTO hashes VALUES ($h,$f,$s,$v)";
        var ph = c.Parameters.Add("$h", SqliteType.Text); var pf = c.Parameters.Add("$f", SqliteType.Text);
        var ps = c.Parameters.Add("$s", SqliteType.Text); var pv = c.Parameters.Add("$v", SqliteType.Integer);
        pv.Value = severity;
        foreach (var r in rows)
        {
            ph.Value = r.Sha256.ToLowerInvariant(); pf.Value = (object?)r.Family ?? DBNull.Value; ps.Value = (object?)r.Source ?? DBNull.Value;
            c.ExecuteNonQuery();
        }
        tx.Commit();
    }

    /// <summary>ClamAV .hsb/.hdb dùng MD5 + kích thước file. Chèn hàng loạt.</summary>
    public void InsertMd5Many(IEnumerable<(string Md5, long Size, string? Family, string? Source)> rows)
    {
        lock (_lock)
        {
            using var tx = _conn.BeginTransaction();
            using var c = _conn.CreateCommand();
            c.Transaction = tx;
            c.CommandText = "INSERT OR REPLACE INTO hashes_md5 VALUES ($h,$z,$f,$s)";
            var ph = c.Parameters.Add("$h", SqliteType.Text); var pz = c.Parameters.Add("$z", SqliteType.Integer);
            var pf = c.Parameters.Add("$f", SqliteType.Text); var ps = c.Parameters.Add("$s", SqliteType.Text);
            foreach (var r in rows)
            {
                ph.Value = r.Md5.ToLowerInvariant(); pz.Value = r.Size; pf.Value = (object?)r.Family ?? DBNull.Value; ps.Value = (object?)r.Source ?? DBNull.Value;
                c.ExecuteNonQuery();
            }
            tx.Commit();
        }
    }

    public int CountMd5() { lock (_lock) { using var c = _conn.CreateCommand(); c.CommandText = "SELECT COUNT(*) FROM hashes_md5"; return Convert.ToInt32(c.ExecuteScalar()); } }

    public HashInfo? LookupMd5(byte[] md5, long size)
    {
        if (_bloomMd5 != null && !_bloomMd5.Contains(md5)) return null;
        string hex = TinyAV.Core.Compat.ToHex(md5).ToLowerInvariant();
        lock (_lock)
        {
            using var c = _conn.CreateCommand();
            c.CommandText = "SELECT family,source FROM hashes_md5 WHERE md5=$h AND size=$z";
            c.Parameters.AddWithValue("$h", hex); c.Parameters.AddWithValue("$z", size);
            using var r = c.ExecuteReader();
            return r.Read() ? new HashInfo(hex, r.IsDBNull(0) ? null : r.GetString(0), r.IsDBNull(1) ? null : r.GetString(1), 2) : null;
        }
    }

    public HashInfo? Lookup(byte[] sha256)
    {
        if (_bloom != null && !_bloom.Contains(sha256)) return null;
        string hex = TinyAV.Core.Compat.ToHex(sha256).ToLowerInvariant();
        lock (_lock)
        {
        using var c = _conn.CreateCommand();
        c.CommandText = "SELECT family,source,severity FROM hashes WHERE sha256=$h";
        c.Parameters.AddWithValue("$h", hex);
        using var r = c.ExecuteReader();
        return r.Read() ? new HashInfo(hex, r.IsDBNull(0) ? null : r.GetString(0), r.IsDBNull(1) ? null : r.GetString(1), r.GetInt32(2)) : null;
        }
    }

    public void Dispose() { lock (_lock) { _conn.Dispose(); SqliteConnection.ClearPool(_conn); } }
}
