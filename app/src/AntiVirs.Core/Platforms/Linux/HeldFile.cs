using AntiVirs.Core.Scanning;
using AntiVirs.Core.Storage;
using Microsoft.Win32.SafeHandles;

namespace AntiVirs.Core.Quarantine;

/// <summary>
/// A file that is read and later removed by its identity, not by its name. Linux cannot stop others from changing it,
/// so changes are noticed instead, and then nothing is removed.
/// </summary>
internal sealed class HeldFile : IDisposable
{
    private readonly SafeFileHandle folder, handle;
    private readonly string name;
    private readonly Posix.Info info;

    private HeldFile(string path, string name, SafeFileHandle folder, SafeFileHandle handle, Posix.Info info)
    {
        (Path, this.name, this.folder, this.handle, this.info) = (path, name, folder, handle, info);
        Origin = Posix.Attribute(path, SafeFile.OriginMark);
        Content = new FileStream(handle, FileAccess.Read, 1);
    }

    public string Path { get; }
    public Stream Content { get; }
    /// <summary>Where the file was downloaded from, when the browser noted it.</summary>
    public string? Origin { get; }
    /// <summary>Permissions, without the bits that would run a restored program as another user.</summary>
    public int? Mode => info.Mode & 0x1FF;
    public DateTime CreatedUtc => info.ModifiedUtc;
    public DateTime ModifiedUtc => info.ModifiedUtc;

    public static HeldFile? Open(string path, out QuarantineResult? problem)
    {
        path = System.IO.Path.GetFullPath(path);
        var name = System.IO.Path.GetFileName(path);
        SafeFileHandle? folder = null, handle = null;
        HeldFile? held = null;
        try
        {
            // Hold the folder first. Everything after this goes through it, so swapping a folder for a link changes nothing.
            folder = Posix.OpenFolder(System.IO.Path.GetDirectoryName(path)!, out var error);
            if (folder is null) { problem = FromError(error); return null; }
            var real = System.IO.Path.Combine(new FileInfo($"/proc/self/fd/{folder.DangerousGetHandle()}").LinkTarget ?? "/", name);
            if (Refusal(real) is { } refusal) { problem = new(QuarantineStatus.Protected, refusal); return null; }
            if (Posix.LookIn(folder, name) is { Kind: Posix.Kind.Link }) { problem = Moved(); return null; }
            handle = Posix.OpenReadIn(folder, name, out error);
            if (handle is null) { problem = error == Posix.ELOOP ? Moved() : FromError(error); return null; }
            if (Posix.Look(handle) is not { Kind: Posix.Kind.File } info) { problem = Moved(); return null; }
            if (FileUsers.Of(info, real) is { Count: > 0 } users) { problem = new(QuarantineStatus.InUse, "檔案正在執行中。", Users: users); return null; }
            if (Posix.HasWriter(handle)) { problem = new(QuarantineStatus.InUse, "有程式正在寫入這個檔案，請稍後再試。"); return null; }
            problem = null;
            return held = new(real, name, folder, handle, info);
        }
        finally { if (held is null) { handle?.Dispose(); folder?.Dispose(); } }
    }

    private static QuarantineResult Moved() => new(QuarantineStatus.Changed, "檔案位置剛剛有變動，或只是一個連結。請重新掃描。");

    private static string? Refusal(string path)
    {
        if (PathRules.IsSystemPath(path)) return "這是系統的檔案，隔離可能讓電腦無法開機。請用套件管理程式重新安裝或移除對應的套件。";
        if (DpkgDatabase.System.Find(path) is { } owner) return $"這個檔案屬於已安裝的套件 {owner.Package}。請用套件管理程式移除該套件。";
        return PathRules.IsUnder(path, AppContext.BaseDirectory) ? "這是 antiVirs 自己的檔案。" : null;
    }

    private static QuarantineResult FromError(int error) => error switch
    {
        Posix.ENOENT or Posix.ENOTDIR => new(QuarantineStatus.Missing, "檔案已經不存在。"),
        Posix.EACCES or Posix.EPERM => new(QuarantineStatus.Failed, "沒有權限處理這個檔案。它可能屬於其他使用者或系統管理員。"),
        Posix.EROFS => new(QuarantineStatus.Failed, "檔案所在的磁碟是唯讀的。"),
        _ => new(QuarantineStatus.Failed, "無法處理這個檔案：" + System.Runtime.InteropServices.Marshal.GetPInvokeErrorMessage(error)),
    };

    /// <summary>Delete the file. Null when done.</summary>
    public QuarantineResult? Remove()
    {
        if (Posix.Look(handle) is not { } now || now.Size != info.Size || now.Modified != info.Modified)
            return new(QuarantineStatus.Changed, "檔案在隔離途中有變動，沒有移除。請重新掃描。");
        // Take the name away first, then check that it was this file. A different file that slipped in gets its name back.
        var aside = $".{Guid.NewGuid():N}.quarantine";
        if (Posix.RenameIn(folder, name, aside) is > 0 and var error) return FromError(error);
        if (Posix.LookIn(folder, aside) is not { } moved || !moved.SameFile(info))
        {
            _ = Posix.RenameIn(folder, aside, name);
            return Moved();
        }
        if (Posix.RemoveIn(folder, aside) is > 0 and var failure)
        {
            _ = Posix.RenameIn(folder, aside, name);
            return FromError(failure);
        }
        return null;
    }

    public static void RestoreOrigin(QuarantineItem item)
    {
        if (item.Mode is { } mode && !OperatingSystem.IsWindows()) File.SetUnixFileMode(item.OriginalPath, (UnixFileMode)(mode & 0x1FF));
        if (item.ZoneIdentifier is { } origin) Posix.SetAttribute(item.OriginalPath, SafeFile.OriginMark, origin);
    }

    public void Dispose()
    {
        Content.Dispose();
        handle.Dispose();
        folder.Dispose();
    }
}
