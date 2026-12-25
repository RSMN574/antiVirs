using System.Reflection.PortableExecutable;

namespace AntiVirs.Core.Scanning;

public sealed record PeFacts(bool Valid, bool Packed, string PackReason)
{
    public static readonly PeFacts Invalid = new(false, false, "");
}

public static class PeAnalysis
{
    private static readonly string[] PackerSections = ["UPX0", "UPX1", ".aspack", ".adata", ".themida", ".vmp0", ".vmp1", ".enigma1", ".MPRESS1", ".petite"];

    public static PeFacts Read(ReadOnlySpan<byte> data)
    {
        try
        {
            using var stream = new MemoryStream(data.ToArray(), writable: false);
            using var reader = new PEReader(stream);
            var headers = reader.PEHeaders;
            foreach (var section in headers.SectionHeaders)
            {
                if (PackerSections.Contains(section.Name, StringComparer.OrdinalIgnoreCase))
                    return new PeFacts(true, true, $"使用加殼工具（區段 {section.Name}）");
            }
            foreach (var section in headers.SectionHeaders)
            {
                if (!section.SectionCharacteristics.HasFlag(SectionCharacteristics.MemExecute)) continue;
                var start = section.PointerToRawData;
                var length = Math.Min(section.SizeOfRawData, data.Length - start);
                if (start <= 0 || length < 4096) continue;
                var entropy = Entropy(data.Slice(start, length));
                if (entropy > 7.3) return new PeFacts(true, true, $"程式碼經過壓縮或加密（亂度 {entropy:0.0}/8）");
            }
            return new PeFacts(true, false, "");
        }
        catch (Exception e) when (e is BadImageFormatException or IOException or ArgumentException or OverflowException or InvalidOperationException)
        {
            return PeFacts.Invalid;
        }
    }

    public static double Entropy(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty) return 0;
        Span<int> counts = stackalloc int[256];
        counts.Clear();
        foreach (var b in data) counts[b]++;
        var entropy = 0.0;
        foreach (var count in counts)
        {
            if (count == 0) continue;
            var p = (double)count / data.Length;
            entropy -= p * Math.Log2(p);
        }
        return entropy;
    }
}
