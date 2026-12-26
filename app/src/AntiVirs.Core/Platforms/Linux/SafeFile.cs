using AntiVirs.Core.Storage;

namespace AntiVirs.Core.Scanning;

/// <summary>Opening files without disturbing the programs that use them.</summary>
public static class SafeFile
{
    /// <param name="skip">Why the file should not be read, when null is returned.</param>
    public static Stream? OpenRead(string path, out string? skip)
    {
        skip = null;
        // Look before opening: merely opening some devices has an effect, and a pipe would wait for its other end.
        var seen = Posix.Look(path);
        if (seen?.Kind == Posix.Kind.Link) { skip = "符號連結，請直接掃描它指向的檔案"; return null; }
        if (seen is { Kind: not Posix.Kind.File }) return null;
        var handle = Posix.OpenRead(path, out var error) ?? throw Posix.ErrorFor(error, path);
        if (Posix.Look(handle) is { Kind: Posix.Kind.File }) return new FileStream(handle, FileAccess.Read, 1);
        handle.Dispose();
        return null;
    }

    public static bool IsBeingWritten(string path)
    {
        if (Posix.Look(path) is not { Kind: Posix.Kind.File }) return false;
        using var handle = Posix.OpenRead(path, out _);
        return handle is not null && Posix.HasWriter(handle);
    }

    /// <summary>Few programs leave this mark, so its absence says nothing.</summary>
    public static bool FromInternet(string path) => Posix.Attribute(path, OriginMark) is { Length: > 0 };

    internal const string OriginMark = "user.xdg.origin.url";

    /// <summary>The number of folders a user may watch is limited (fs.inotify.max_user_watches).</summary>
    public static bool IsWatchLimit(Exception error) => (error.HResult & 0xFFFF) is Posix.ENOSPC or Posix.EMFILE
        || error.Message.Contains("inotify", StringComparison.OrdinalIgnoreCase);
}
