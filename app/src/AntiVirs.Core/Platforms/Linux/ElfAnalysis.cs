using System.Buffers.Binary;

namespace AntiVirs.Core.Scanning;

internal static class ElfAnalysis
{
    /// <summary>Why the program looks compressed or stripped to hinder a look inside. Null when it does not.</summary>
    public static (int Score, string Reason)? Obscured(ReadOnlySpan<byte> content)
    {
        if (content.Length < 64 || !FileKinds.LooksLikeElf(content)) return null;
        if (content[..Math.Min(content.Length, 1024)].IndexOf("UPX!"u8) >= 0) return (15, "程式經過 UPX 壓縮");
        var wide = content[4] == 2;
        var big = content[5] == 2;
        var field = content.Slice(wide ? 60 : 48, 2);                       // e_shnum: how many sections the program describes
        var sections = big ? BinaryPrimitives.ReadUInt16BigEndian(field) : BinaryPrimitives.ReadUInt16LittleEndian(field);
        return sections == 0 ? (10, "程式沒有區段表，常見於加殼的程式") : null;
    }
}
