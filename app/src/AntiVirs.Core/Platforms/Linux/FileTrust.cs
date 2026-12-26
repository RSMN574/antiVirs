using System.Buffers.Binary;
using System.Security.Cryptography;
using AntiVirs.Core.Storage;

namespace AntiVirs.Core.Scanning;

/// <summary>Where a program comes from. Linux programs carry no signature, so ask the package manager.</summary>
public static class FileTrust
{
    public const string Doubt = "不屬於任何已安裝的套件", ShortDoubt = "來源不明";

    public static SignatureInfo Check(string path)
    {
        try
        {
            // A snap is a read-only image that snapd verified when it was installed.
            if (path.StartsWith("/snap/", StringComparison.Ordinal) && MountTable.All().Any(m => m.Type == "squashfs" && PathRules.IsUnder(path, m.Point)))
                return new(SignatureState.Packaged, path.Split('/')[2] + "（snap）");
            if (!DpkgDatabase.System.Available) return SignatureInfo.Unknown;
            var real = Real(path);
            if (DpkgDatabase.System.Find(real) is not { } known) return new(SignatureState.Unsigned, "");
            using var file = SafeFile.OpenRead(real, out _);
            if (file is null) return SignatureInfo.Unknown;
            Span<byte> hash = stackalloc byte[16];
            MD5.HashData(file, hash);
            return new(BinaryPrimitives.ReadUInt128BigEndian(hash) == known.Md5 ? SignatureState.Packaged : SignatureState.Invalid, known.Package);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return SignatureInfo.Unknown; }
    }

    public static string Origin(string signer) => $"套件：{signer}";

    private static string Real(string path) => File.ResolveLinkTarget(path, returnFinalTarget: true)?.FullName ?? path;
}
