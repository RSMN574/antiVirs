using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace AntiVirs.Core.Storage;

/// <summary>The few system calls .NET has no method for.</summary>
internal static unsafe partial class Posix
{
    private const string C = "libc.so.6";
    private const int AtCurrentFolder = -100, AtSymlinkNoFollow = 0x100, AtEmptyPath = 0x1000;
    private const int NonBlocking = 0x800, CloseOnExec = 0x80000;
    // These two differ between processors.
    private static readonly int NoFollow = RuntimeInformation.ProcessArchitecture is Architecture.Arm64 or Architecture.Arm ? 0x8000 : 0x20000;
    private static readonly int Folder = RuntimeInformation.ProcessArchitecture is Architecture.Arm64 or Architecture.Arm ? 0x4000 : 0x10000;
    private const int PathOnly = 0x200000;

    public const int EPERM = 1, ENOENT = 2, EINTR = 4, EACCES = 13, ENOTDIR = 20, EMFILE = 24, ENOSPC = 28, EROFS = 30, ELOOP = 40;

    public enum Kind { Other, File, Folder, Link }

    /// <param name="Modified">Seconds and nanoseconds, to notice any change.</param>
    public readonly record struct Info(Kind Kind, int Mode, uint User, uint Links, ulong Device, ulong Inode, long Size, (long, uint) Modified, (long, uint) Changed)
    {
        public bool SameFile(Info other) => (Device, Inode) == (other.Device, other.Inode);
        public DateTime ModifiedUtc => DateTimeOffset.FromUnixTimeSeconds(Modified.Item1).AddTicks(Modified.Item2 / 100).UtcDateTime;
    }

    /// <summary>What a path is, without following a link and without opening anything.</summary>
    public static Info? Look(string path) => Stat(AtCurrentFolder, path, AtSymlinkNoFollow);
    public static Info? LookIn(SafeFileHandle folder, string name) => Stat((int)folder.DangerousGetHandle(), name, AtSymlinkNoFollow);
    public static Info? Look(SafeFileHandle file) => Stat((int)file.DangerousGetHandle(), "", AtEmptyPath);
    /// <summary>Follows links, including the special ones in /proc.</summary>
    public static Info? LookThrough(string path) => Stat(AtCurrentFolder, path, 0);

    private static Info? Stat(int folder, string path, int flags)
    {
        var b = stackalloc byte[256];                                       // struct statx is the same on every processor
        if (statx(folder, path, flags, 0x7FF, b) != 0) return null;
        int mode = *(ushort*)(b + 28);
        var kind = (mode & 0xF000) switch { 0x8000 => Kind.File, 0x4000 => Kind.Folder, 0xA000 => Kind.Link, _ => Kind.Other };
        return new(kind, mode & 0xFFF, *(uint*)(b + 20), *(uint*)(b + 16), (ulong)*(uint*)(b + 136) << 32 | *(uint*)(b + 140), *(ulong*)(b + 32), (long)*(ulong*)(b + 40),
            (*(long*)(b + 112), *(uint*)(b + 120)), (*(long*)(b + 96), *(uint*)(b + 104)));
    }

    /// <summary>Open for reading. Never follows a link in the last part, never waits for the other end of a pipe.</summary>
    public static SafeFileHandle? OpenRead(string path, out int error) => Open(AtCurrentFolder, path, NonBlocking | CloseOnExec | NoFollow, out error);
    public static SafeFileHandle? OpenReadIn(SafeFileHandle folder, string name, out int error) =>
        Open((int)folder.DangerousGetHandle(), name, NonBlocking | CloseOnExec | NoFollow, out error);
    public static SafeFileHandle? OpenFolder(string path, out int error) => Open(AtCurrentFolder, path, PathOnly | CloseOnExec | Folder, out error);

    private static SafeFileHandle? Open(int folder, string path, int flags, out int error)
    {
        int file;
        do file = openat(folder, path, flags); while (file < 0 && Marshal.GetLastPInvokeError() == EINTR);
        error = file < 0 ? Marshal.GetLastPInvokeError() : 0;
        return file < 0 ? null : new SafeFileHandle(file, ownsHandle: true);
    }

    public static Exception ErrorFor(int error, string path) => error switch
    {
        EACCES or EPERM => new UnauthorizedAccessException($"沒有權限：{path}"),
        ENOENT or ENOTDIR => new FileNotFoundException(null, path),
        _ => new IOException($"{Marshal.GetPInvokeErrorMessage(error)}：{path}", error),
    };

    /// <summary>
    /// Whether some program has the file open for writing. The system only grants a read lease when nobody does.
    /// Works for the user's own files; for others the answer is no.
    /// </summary>
    public static bool HasWriter(SafeFileHandle file)
    {
        const int setSignal = 10, setLease = 1024, readLease = 0, noLease = 2, tryAgain = 11, harmlessSignal = 23;
        var f = (int)file.DangerousGetHandle();
        // The signal for a broken lease would end this process by default. SIGURG is ignored by default.
        if (fcntl(f, setSignal, harmlessSignal) != 0) return false;
        if (fcntl(f, setLease, readLease) == 0) { _ = fcntl(f, setLease, noLease); return false; }
        return Marshal.GetLastPInvokeError() == tryAgain;
    }

    /// <summary>Rename inside one folder. Never replaces a file.</summary>
    public static int RenameIn(SafeFileHandle folder, string from, string to)
    {
        var f = (int)folder.DangerousGetHandle();
        if (renameat2(f, from, f, to, 1) == 0) return 0;
        var error = Marshal.GetLastPInvokeError();
        if (error is not (22 or 38)) return error;                          // some file systems cannot promise "never replaces"
        if (LookIn(folder, to) is not null) return 17;
        return renameat(f, from, f, to) == 0 ? 0 : Marshal.GetLastPInvokeError();
    }

    public static int RemoveIn(SafeFileHandle folder, string name) => unlinkat((int)folder.DangerousGetHandle(), name, 0) == 0 ? 0 : Marshal.GetLastPInvokeError();

    public static string? Attribute(string path, string name)
    {
        var buffer = stackalloc byte[2048];
        var length = lgetxattr(path, name, buffer, 2048);
        return length > 0 ? System.Text.Encoding.UTF8.GetString(buffer, (int)length).TrimEnd('\0') : null;
    }

    public static void SetAttribute(string path, string name, string value)
    {
        var bytes = System.Text.Encoding.UTF8.GetBytes(value);
        fixed (byte* p = bytes) _ = lsetxattr(path, name, p, (nuint)bytes.Length, 0);
    }

    public static readonly uint User = geteuid();

    [LibraryImport(C, SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int statx(int folder, string path, int flags, uint mask, byte* buffer);
    [LibraryImport(C, SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int openat(int folder, string path, int flags);
    [LibraryImport(C, SetLastError = true)]
    private static partial int fcntl(int file, int command, int value);
    [LibraryImport(C, SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int renameat2(int fromFolder, string from, int toFolder, string to, uint flags);
    [LibraryImport(C, SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int renameat(int fromFolder, string from, int toFolder, string to);
    [LibraryImport(C, SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int unlinkat(int folder, string name, int flags);
    [LibraryImport(C, SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial nint lgetxattr(string path, string name, byte* value, nuint size);
    [LibraryImport(C, SetLastError = true, StringMarshalling = StringMarshalling.Utf8)]
    private static partial int lsetxattr(string path, string name, byte* value, nuint size, int flags);
    [LibraryImport(C)]
    private static partial uint geteuid();
}
