using System.Buffers.Binary;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using AntiVirs.Core.Scanning;
using AntiVirs.Core.Storage;
using Microsoft.Win32.SafeHandles;

namespace AntiVirs.Core.Quarantine;

public sealed record QuarantineItem(
    string Id, string OriginalPath, string Sha256, long Size, string ThreatName, Verdict Verdict, IReadOnlyList<string> Reasons,
    DateTimeOffset QuarantinedAt, DateTime CreatedUtc, DateTime ModifiedUtc, string? ZoneIdentifier, string ProtectedKey);

public enum QuarantineStatus { Done, Missing, Protected, InUse, Changed, Failed }

public sealed record QuarantineResult(QuarantineStatus Status, string Message, QuarantineItem? Item = null, IReadOnlyList<FileUser>? Users = null);

/// <summary>
/// Moves files into encrypted containers and back. Call it only after the user has confirmed.
/// The original is deleted last, through the handle it was read from, once the container has been read back.
/// </summary>
public sealed partial class QuarantineStore(AppData data, AllowList allowed)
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
            // First hold the file so it cannot change, and decide. Windows reads signatures and streams only while
            // nobody holds delete access, so that comes second.
            using var pin = CreateFile(LongPath(Path.GetFullPath(detection.Path)), GenericRead, ShareRead | ShareDelete, 0, OpenExisting, 0, 0);
            if (pin.IsInvalid) return FromError(Marshal.GetLastPInvokeError(), detection.Path);
            var path = FinalPath(pin) ?? Path.GetFullPath(detection.Path);      // follows links
            if (Refusal(path) is { } refusal) return new(QuarantineStatus.Protected, refusal);
            var zone = ReadZone(path);
            var info = new FileInfo(path);

            using var handle = CreateFile(LongPath(path), GenericRead | Delete, ShareRead | ShareDelete, 0, OpenExisting, 0, 0);
            if (handle.IsInvalid) return FromError(Marshal.GetLastPInvokeError(), path);
            if (!path.Equals(FinalPath(handle) ?? path, StringComparison.OrdinalIgnoreCase)) return new(QuarantineStatus.Changed, "檔案位置剛剛有變動，請重新掃描。");
            pin.Dispose();
            Directory.CreateDirectory(data.QuarantineDirectory);
            var key = RandomNumberGenerator.GetBytes(32);
            using var source = new FileStream(handle, FileAccess.Read, 1);
            var size = source.Length;
            string sha256;
            using (var target = new FileStream(container, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                sha256 = Encrypt(source, target, key);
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

            var item = new QuarantineItem(id, path, sha256, size, detection.Name, detection.Verdict, detection.Reasons, DateTimeOffset.Now,
                info.CreationTimeUtc, info.LastWriteTimeUtc, zone,
                Convert.ToBase64String(ProtectedData.Protect(key, null, DataProtectionScope.CurrentUser)));
            AppData.Save(MetadataPath(id), item);

            if (!MarkForDeletion(handle, out var error))
            {
                File.Delete(container);
                File.Delete(MetadataPath(id));
                handle.Dispose();       // the Restart Manager cannot see a running program while we hold delete access
                return FromError(error, path);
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
            var key = ProtectedData.Unprotect(Convert.FromBase64String(item.ProtectedKey), null, DataProtectionScope.CurrentUser);
            using (var source = File.OpenRead(ContainerPath(id)))
            using (var target = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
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
            if (item.ZoneIdentifier is not null) File.WriteAllText(item.OriginalPath + ":Zone.Identifier", item.ZoneIdentifier);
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

    private static string? Refusal(string path)
    {
        if (PathRules.IsWindowsPath(path)) return "這是 Windows 系統資料夾內的檔案。隔離可能讓電腦無法開機，因此不處理。請改用 Defender。";
        if (PathRules.IsUnder(path, AppContext.BaseDirectory)) return "這是 antiVirs 自己的檔案。";
        var signature = Authenticode.Check(path);
        if (signature.IsMicrosoft) return "這個檔案有 Microsoft 的有效簽章，不會隔離。";
        if (signature.IsValid && signature.Signer.Length == 0) return "這個檔案有有效簽章，但讀不出簽署者，因此不處理。";
        return null;
    }

    private static QuarantineResult FromError(int error, string path) => error switch
    {
        2 or 3 => new(QuarantineStatus.Missing, "檔案已經不存在。"),
        5 or 32 or 33 or 1224 when FileUsers.Of(path) is { Count: > 0 } users =>
            new(QuarantineStatus.InUse, "檔案正在使用中：" + string.Join("、", users.Select(u => u.Name).Distinct()), null, users),
        5 => new(QuarantineStatus.Failed, "沒有權限移動這個檔案。請以系統管理員身分執行 antiVirs 後再試。"),
        225 or 226 => new(QuarantineStatus.Failed, "Defender 已攔截這個檔案，請到「Windows 安全性」處理。"),
        _ => new(QuarantineStatus.Failed, new Win32Exception(error).Message),
    };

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

    private static string? ReadZone(string path)
    {
        try
        {
            var text = File.ReadAllText(path + ":Zone.Identifier");
            return text.Length <= 8192 ? text : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException) { return null; }
    }

    private static void TryDelete(string path)
    {
        try { File.Delete(path); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
    }

    private const uint GenericRead = 0x80000000, Delete = 0x00010000, ShareRead = 1, ShareDelete = 4, OpenExisting = 3;

    private static unsafe string? FinalPath(SafeFileHandle handle)
    {
        var buffer = new char[32768];
        int length;
        fixed (char* p = buffer) length = GetFinalPathNameByHandle(handle, p, buffer.Length, 0);
        if (length <= 0 || length >= buffer.Length) return null;
        var path = new string(buffer, 0, length);
        return path.StartsWith(@"\\?\UNC\", StringComparison.Ordinal) ? @"\\" + path[8..]
            : path.StartsWith(@"\\?\", StringComparison.Ordinal) ? path[4..] : path;
    }

    private static string LongPath(string path) =>
        path.StartsWith(@"\\?\", StringComparison.Ordinal) ? path : path.StartsWith(@"\\", StringComparison.Ordinal) ? @"\\?\UNC\" + path[2..] : @"\\?\" + path;

    private static bool MarkForDeletion(SafeFileHandle handle, out int error)
    {
        uint flags = 0x1 | 0x2 | 0x10;                                       // delete, POSIX semantics, ignore read-only
        if (SetFileInformationByHandle(handle, 21, ref flags, 4)) { error = 0; return true; }
        error = Marshal.GetLastPInvokeError();
        if (error is not (1 or 50 or 87)) return false;                      // file system without the extended call (FAT, exFAT)
        flags = 1;
        var done = SetFileInformationByHandle(handle, 4, ref flags, 1);
        error = done ? 0 : Marshal.GetLastPInvokeError();
        return done;
    }

    [LibraryImport("kernel32.dll", EntryPoint = "CreateFileW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    private static partial SafeFileHandle CreateFile(string name, uint access, uint share, nint security, uint disposition, uint flags, nint template);

    [LibraryImport("kernel32.dll", EntryPoint = "GetFinalPathNameByHandleW", SetLastError = true)]
    private static unsafe partial int GetFinalPathNameByHandle(SafeFileHandle handle, char* path, int size, uint flags);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetFileInformationByHandle(SafeFileHandle handle, int infoClass, ref uint info, uint size);
}
