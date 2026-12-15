using System.Reflection.PortableExecutable;
using System.Text;

namespace TinyAV.Core.Scanners;

public sealed record PeInfo(double MaxEntropy, int InjectionApis, bool IsPe);

public static class PeAnalyzer
{
    private static readonly string[] InjectionApiNames =
        { "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection", "SetWindowsHookEx" };

    public static double Entropy(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty) return 0;
        var freq = new int[256];
        foreach (var b in data) freq[b]++;
        double h = 0, n = data.Length;
        foreach (var f in freq) if (f > 0) { double p = f / n; h -= p * Math.Log(p, 2); }
        return h;
    }

    public static PeInfo Analyze(string path)
    {
        try
        {
            var bytes = File.ReadAllBytes(path);
            using var pe = new PEReader(new MemoryStream(bytes));
            if (!pe.HasMetadata && pe.PEHeaders.PEHeader == null) return new(0, 0, false);
            double max = 0;
            foreach (var s in pe.PEHeaders.SectionHeaders)
            {
                if (s.SizeOfRawData < 1024 || s.PointerToRawData + s.SizeOfRawData > bytes.Length) continue;
                max = Math.Max(max, Entropy(bytes.AsSpan(s.PointerToRawData, s.SizeOfRawData)));
            }
            // IAT thô: tìm tên API ASCII trong file (đủ dùng cho điểm nghi vấn)
            var text = Encoding.GetEncoding(28591).GetString(bytes);
            int apis = InjectionApiNames.Count(a => text.Contains(a, StringComparison.Ordinal));
            return new(max, apis, true);
        }
        catch { return new(0, 0, false); }
    }
}
