// Polyfill cho C# hiện đại trên .NET Framework 4.8
namespace System.Runtime.CompilerServices { internal static class IsExternalInit { } }

namespace System
{
    internal readonly struct Index
    {
        private readonly int _v;
        public Index(int value, bool fromEnd = false) { _v = fromEnd ? ~value : value; }
        public static implicit operator Index(int value) => new Index(value);
        public int GetOffset(int length) => _v < 0 ? length + ~_v : _v;
    }
    internal readonly struct Range
    {
        public Index Start { get; }
        public Index End { get; }
        public Range(Index start, Index end) { Start = start; End = end; }
        public (int Offset, int Length) GetOffsetAndLength(int length)
        { int s = Start.GetOffset(length), e = End.GetOffset(length); return (s, e - s); }
    }
}

namespace TinyAV.Core
{
    using System.Security.Cryptography;
    internal static class Compat
    {
        public static string ToHex(byte[] b) => BitConverter.ToString(b).Replace("-", "");
        public static byte[] Sha256(byte[] b) { using var s = SHA256.Create(); return s.ComputeHash(b); }
        public static byte[] Sha256(Stream st) { using var s = SHA256.Create(); return s.ComputeHash(st); }
        public static byte[] Random(int n) { var b = new byte[n]; using var r = RandomNumberGenerator.Create(); r.GetBytes(b); return b; }
        public static void Write(Stream s, byte[] b) => s.Write(b, 0, b.Length);
    }
}

namespace System
{
    internal static class StringPolyfills
    {
        public static bool Contains(this string s, string v, StringComparison c) => s.IndexOf(v, c) >= 0;
    }
}
