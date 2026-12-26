namespace AntiVirs.Core.Scanning;

public static partial class FileKinds
{
    private static FileKind DetectNative(ReadOnlySpan<byte> head, FileKind byName) => byName;

    /// <summary>Whether an entry of an archive is worth unpacking, judged by its name.</summary>
    public static bool MayMatter(string name) => FromName(name) != FileKind.Other;

    public static bool NotWorthOpening(string path) => IsBulkData(path);
}
