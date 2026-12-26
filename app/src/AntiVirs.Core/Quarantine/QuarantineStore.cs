using System.Buffers.Binary;
using System.Security.Cryptography;
using AntiVirs.Core.Scanning;
using AntiVirs.Core.Storage;

namespace AntiVirs.Core.Quarantine;

public sealed record QuarantineItem(
    string Id, string OriginalPath, string Sha256, long Size, string ThreatName, Verdict Verdict, IReadOnlyList<string> Reasons,
    DateTimeOffset QuarantinedAt, DateTime CreatedUtc, DateTime ModifiedUtc, string? ZoneIdentifier, string ProtectedKey,
    int? Mode = null);

public enum QuarantineStatus { Done, Missing, Protected, InUse, Changed, Failed }

public sealed record QuarantineResult(QuarantineStatus Status, string Message, QuarantineItem? Item = null, IReadOnlyList<FileUser>? Users = null);

/// <summary>
/// Moves files into encrypted containers and back. Call it only after the user has confirmed.
/// The original is deleted last, by the same handle or file identity it was read from, once the container has been read back.
/// </summary>
public sealed class QuarantineStore(AppData data, AllowList allowed)
{
    private const int ChunkSize = 1 << 20;
    private static ReadOnlySpan<byte> Magic => "AVQ1"u8;

    public IReadOnlyList<QuarantineItem> Items()
    {
        if (!Directory.Exists(data.QuarantineDirectory)) return [];
        return [.. Directory.EnumerateFiles(data.QuarantineDirectory, "*.json")
            .Select(AppData.Load<QuarantineItem>).OfType<QuarantineItem>()
            .Where(i => File.Exists(ContainerPath(i.Id)))
            .OrderByDescending(i => i.QuarantinedAt)];
    }

    /// <param name="expectedSha256">Hash seen by the scan. A file that changed since then is left alone.</param>
    public QuarantineResult Add(Detection detection, string? expectedSha256 = null)
    {
        expectedSha256 ??= detection.InnerPath is null ? detection.Sha256 : null;
        var id = Guid.NewGuid().ToString("N");
        var container = ContainerPath(id);
        try
        {
            using var file = HeldFile.Open(detection.Path, out var problem);
            if (file is null) return problem!;
            AppData.CreatePrivateFolder(data.QuarantineDirectory);
            var key = RandomNumberGenerator.GetBytes(32);
            var size = file.Content.Length;
            string sha256;
            using (var target = AppData.CreatePrivateFile(container))
            {
                sha256 = Encrypt(file.Content, target, key);
                target.Flush(flushToDisk: true);
            }
            if (!string.IsNullOrEmpty(expectedSha256) && !sha256.Equals(expectedSha256, StringComparison.OrdinalIgnoreCase))
            {
                File.Delete(container);
                return new(QuarantineStatus.Changed, "檔案在掃描之後有變動，請重新掃描。");
            }
            using (var check = File.OpenRead(container))
            {
                if (Decrypt(check, Stream.Null, key) != sha256) throw new InvalidDataException("隔離檔驗證失敗");
            }

            var item = new QuarantineItem(id, file.Path, sha256, size, detection.Name, detection.Verdict, detection.Reasons, DateTimeOffset.Now,
                file.CreatedUtc, file.ModifiedUtc, file.Origin, Convert.ToBase64String(UserSecret.Protect(key)), file.Mode);
            AppData.Save(MetadataPath(id), item);

            if (file.Remove() is { } failure)
            {
                File.Delete(container);
                File.Delete(MetadataPath(id));
                return failure;
            }
            return new(QuarantineStatus.Done, "已隔離", item);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException or InvalidDataException)
        {
            // Reached only before the original was marked for deletion, so nothing is lost.
            TryDelete(container);
            TryDelete(MetadataPath(id));
            return new(QuarantineStatus.Failed, "隔離失敗：" + e.Message);
        }
    }

    /// <summary>Put a file back where it was, and trust it from now on. Never overwrites.</summary>
    public (bool Ok, string Message) Restore(string id)
    {
        if (Items().FirstOrDefault(i => i.Id == id) is not { } item) return (false, "找不到這個隔離項目。");
        if (File.Exists(item.OriginalPath) || Directory.Exists(item.OriginalPath)) return (false, "原本的位置已經有同名的檔案，沒有覆寫。請先移走該檔案。");
        var folder = Path.GetDirectoryName(item.OriginalPath)!;
        var temp = Path.Combine(folder, $".{id}.restore");
        try
        {
            Directory.CreateDirectory(folder);
            var key = UserSecret.Unprotect(Convert.FromBase64String(item.ProtectedKey));
            using (var source = File.OpenRead(ContainerPath(id)))
            using (var target = AppData.CreatePrivateFile(temp))
            {
                if (Decrypt(source, target, key) != item.Sha256) throw new InvalidDataException("內容驗證失敗");
                target.Flush(flushToDisk: true);
            }
            allowed.Add(item.Sha256, Path.GetFileName(item.OriginalPath));
            File.Move(temp, item.OriginalPath, overwrite: false);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or CryptographicException or InvalidDataException or FormatException)
        {
            TryDelete(temp);
            return (false, "還原失敗，檔案仍在隔離區：" + e.Message);
        }
        try
        {
            HeldFile.RestoreOrigin(item);
            File.SetCreationTimeUtc(item.OriginalPath, item.CreatedUtc);
            File.SetLastWriteTimeUtc(item.OriginalPath, item.ModifiedUtc);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException) { data.Log("restore metadata: " + e.Message); }
        DeleteForever(id);
        return (true, "已還原，並加入信任清單。");
    }

    /// <summary>Remove a quarantined copy for good.</summary>
    public void DeleteForever(string id)
    {
        if (!Guid.TryParseExact(id, "N", out _)) throw new ArgumentException("bad id", nameof(id));
        TryDelete(ContainerPath(id));
        TryDelete(MetadataPath(id));
    }

    private string ContainerPath(string id) => Path.Combine(data.QuarantineDirectory, id + ".avq");
    private string MetadataPath(string id) => Path.Combine(data.QuarantineDirectory, id + ".json");

    // Container: magic, then chunks of [length:4][tag:16][ciphertext]. Every file has its own key, so the
    // chunk number is a safe nonce. The "last" flag is authenticated, which makes truncation detectable.
    internal static string Encrypt(Stream source, Stream target, byte[] key)
    {
        using var aes = new AesGcm(key, 16);
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] plain = new byte[ChunkSize], cipher = new byte[ChunkSize], tag = new byte[16];
        Span<byte> nonce = stackalloc byte[12], length = stackalloc byte[4];
        nonce.Clear();
        target.Write(Magic);
        for (ulong index = 0; ; index++)
        {
            var read = source.ReadAtLeast(plain, ChunkSize, throwOnEndOfStream: false);
            var last = read < ChunkSize;
            hash.AppendData(plain, 0, read);
            BinaryPrimitives.WriteUInt64LittleEndian(nonce, index);
            aes.Encrypt(nonce, plain.AsSpan(0, read), cipher.AsSpan(0, read), tag, [last ? (byte)1 : (byte)0]);
            BinaryPrimitives.WriteInt32LittleEndian(length, read);
            target.Write(length);
            target.Write(tag);
            target.Write(cipher, 0, read);
            if (last) return Convert.ToHexStringLower(hash.GetHashAndReset());
        }
    }

    internal static string Decrypt(Stream source, Stream target, byte[] key)
    {
        using var aes = new AesGcm(key, 16);
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] plain = new byte[ChunkSize], cipher = new byte[ChunkSize], tag = new byte[16];
        Span<byte> nonce = stackalloc byte[12], length = stackalloc byte[4], magic = stackalloc byte[4];
        nonce.Clear();
        source.ReadExactly(magic);
        if (!magic.SequenceEqual(Magic)) throw new InvalidDataException("不是隔離檔");
        for (ulong index = 0; ; index++)
        {
            source.ReadExactly(length);
            var size = BinaryPrimitives.ReadInt32LittleEndian(length);
            if (size is < 0 or > ChunkSize) throw new InvalidDataException("隔離檔損壞");
            source.ReadExactly(tag);
            source.ReadExactly(cipher, 0, size);
            var last = size < ChunkSize;
            BinaryPrimitives.WriteUInt64LittleEndian(nonce, index);
            aes.Decrypt(nonce, cipher.AsSpan(0, size), tag, plain.AsSpan(0, size), [last ? (byte)1 : (byte)0]);
            hash.AppendData(plain, 0, size);
            target.Write(plain, 0, size);
            if (last) return Convert.ToHexStringLower(hash.GetHashAndReset());
        }
    }

    private static void TryDelete(string path)
    {
        try { File.Delete(path); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }
}
