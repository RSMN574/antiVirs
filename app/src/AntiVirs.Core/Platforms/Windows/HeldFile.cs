using System.ComponentModel;
using System.Runtime.InteropServices;
using AntiVirs.Core.Scanning;
using AntiVirs.Core.Storage;
using Microsoft.Win32.SafeHandles;

namespace AntiVirs.Core.Quarantine;

/// <summary>A file that cannot change while it is held, and can be deleted through the handle it was read from.</summary>
internal sealed partial class HeldFile : IDisposable
{
    private readonly SafeFileHandle handle;

    private HeldFile(string path, SafeFileHandle handle, string? origin, FileInfo info)
    {
        (Path, this.handle, Origin) = (path, handle, origin);
        (CreatedUtc, ModifiedUtc) = (info.CreationTimeUtc, info.LastWriteTimeUtc);
        Content = new FileStream(handle, FileAccess.Read, 1);
    }

    public string Path { get; }
    public Stream Content { get; }
    /// <summary>The mark Windows puts on downloads.</summary>
    public string? Origin { get; }
    public int? Mode => null;
    public DateTime CreatedUtc { get; }
    public DateTime ModifiedUtc { get; }

    public static HeldFile? Open(string name, out QuarantineResult? problem)
    {
        // First hold the file so it cannot change, and decide. Windows reads signatures and streams only while
        // nobody holds delete access, so that comes second.
        using var pin = CreateFile(LongPath(System.IO.Path.GetFullPath(name)), GenericRead, ShareRead | ShareDelete, 0, OpenExisting, 0, 0);
        if (pin.IsInvalid) { problem = FromError(Marshal.GetLastPInvokeError(), name); return null; }
        var path = FinalPath(pin) ?? System.IO.Path.GetFullPath(name);      // follows links
        if (Refusal(path) is { } refusal) { problem = new(QuarantineStatus.Protected, refusal); return null; }
        var zone = ReadZone(path);
        var info = new FileInfo(path);
        info.Refresh();

        var handle = CreateFile(LongPath(path), GenericRead | Delete, ShareRead | ShareDelete, 0, OpenExisting, 0, 0);
        if (handle.IsInvalid) { problem = FromError(Marshal.GetLastPInvokeError(), path); handle.Dispose(); return null; }
        if (!path.Equals(FinalPath(handle) ?? path, StringComparison.OrdinalIgnoreCase))
        {
            handle.Dispose();
            problem = new(QuarantineStatus.Changed, "檔案位置剛剛有變動，請重新掃描。");
            return null;
        }
        problem = null;
        return new(path, handle, zone, info);
    }

    /// <summary>Delete the file. Null when done.</summary>
    public QuarantineResult? Remove()
    {
        if (MarkForDeletion(handle, out var error)) return null;
        handle.Dispose();       // the Restart Manager cannot see a running program while we hold delete access
        return FromError(error, Path);
    }

    public static void RestoreOrigin(QuarantineItem item)
    {
        if (item.ZoneIdentifier is not null) File.WriteAllText(item.OriginalPath + ":Zone.Identifier", item.ZoneIdentifier);
    }

    public void Dispose()
    {
        Content.Dispose();
        handle.Dispose();
    }

    private static string? Refusal(string path)
    {
        if (PathRules.IsSystemPath(path)) return "這是 Windows 系統資料夾內的檔案。隔離可能讓電腦無法開機，因此不處理。請改用 Defender。";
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

    private static string? ReadZone(string path)
    {
        try
        {
            var text = File.ReadAllText(path + ":Zone.Identifier");
            return text.Length <= 8192 ? text : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException) { return null; }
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
