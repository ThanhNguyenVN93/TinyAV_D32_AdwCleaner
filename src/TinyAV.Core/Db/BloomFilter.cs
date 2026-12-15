using System.Buffers.Binary;

namespace TinyAV.Core.Db;

/// <summary>
/// Bloom filter cho SHA-256 (hex). Định dạng bloom.bin: "TBF1" | uint32 numBits | uint32 k | bits[].
/// Băng hash: h1 = 8 byte đầu, h2 = 8 byte tiếp theo của SHA-256 (double hashing). Phải khớp DbBuilder (cùng class này ghi bloom.bin).
/// </summary>
public sealed class BloomFilter
{
    private readonly byte[] _bits;
    public uint NumBits { get; }
    public uint K { get; }

    public BloomFilter(uint numBits, uint k)
    {
        NumBits = numBits; K = k;
        _bits = new byte[(numBits + 7) / 8];
    }

    private BloomFilter(uint numBits, uint k, byte[] bits) { NumBits = numBits; K = k; _bits = bits; }

    public static BloomFilter ForCapacity(int items, double fpRate = 0.001)
    {
        items = Math.Max(items, 1);
        double m = -items * Math.Log(fpRate) / (Math.Log(2) * Math.Log(2));
        uint bits = (uint)Math.Max(64, Math.Ceiling(m));
        uint k = (uint)Math.Max(1, Math.Round(bits / (double)items * Math.Log(2)));
        return new BloomFilter(bits, k);
    }

    private static (ulong h1, ulong h2) Split(ReadOnlySpan<byte> sha256)
        => (BinaryPrimitives.ReadUInt64BigEndian(sha256[..8]), BinaryPrimitives.ReadUInt64BigEndian(sha256.Slice(8, 8)) | 1UL);

    public void Add(ReadOnlySpan<byte> sha256)
    {
        var (h1, h2) = Split(sha256);
        for (uint i = 0; i < K; i++)
        {
            ulong idx = (h1 + i * h2) % NumBits;
            _bits[idx >> 3] |= (byte)(1 << (int)(idx & 7));
        }
    }

    public bool Contains(ReadOnlySpan<byte> sha256)
    {
        var (h1, h2) = Split(sha256);
        for (uint i = 0; i < K; i++)
        {
            ulong idx = (h1 + i * h2) % NumBits;
            if ((_bits[idx >> 3] & (1 << (int)(idx & 7))) == 0) return false;
        }
        return true;
    }

    public void Save(string path)
    {
        using var fs = File.Create(path);
        Compat.Write(fs, new byte[] { (byte)'T', (byte)'B', (byte)'F', (byte)'1' });
        var hdr = new byte[8];
        BinaryPrimitives.WriteUInt32LittleEndian(hdr, NumBits);
        BinaryPrimitives.WriteUInt32LittleEndian(hdr.AsSpan(4), K);
        Compat.Write(fs, hdr);
        Compat.Write(fs, _bits);
    }

    public static BloomFilter Load(string path)
    {
        var data = File.ReadAllBytes(path);
        if (data.Length < 12 || data[0] != 'T' || data[1] != 'B' || data[2] != 'F' || data[3] != '1')
            throw new InvalidDataException("bloom.bin không hợp lệ");
        uint m = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(4));
        uint k = BinaryPrimitives.ReadUInt32LittleEndian(data.AsSpan(8));
        if (data.Length - 12 < (m + 7) / 8) throw new InvalidDataException("bloom.bin bị cắt cụt");
        return new BloomFilter(m, k, data.AsSpan(12, (int)((m + 7) / 8)).ToArray());
    }
}
