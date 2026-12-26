namespace AntiVirs.Core.Scanning;

public static partial class FileKinds
{
    static partial void AddNative(Action<FileKind, string> add)
    {
        add(FileKind.Script, ".sh .bash .zsh .ksh .fish .csh .pl .rb .php .run .command .bashrc .bash_profile .bash_login .bash_logout .bash_aliases .profile .zshrc .zprofile .zshenv .zlogin .xprofile .xsessionrc");
        add(FileKind.Launcher, ".desktop");
        add(FileKind.Archive, ".tar .tgz .gz .deb");
        add(FileKind.Package, ".bz2 .zst .rpm .snap .flatpak .flatpakref .tbz2 .txz .tzst");
    }

    public static bool LooksLikeElf(ReadOnlySpan<byte> head) => head.StartsWith("\u007FELF"u8);

    private static FileKind DetectNative(ReadOnlySpan<byte> head, FileKind byName)
    {
        if (LooksLikeElf(head)) return FileKind.Elf;
        return byName is FileKind.Other or FileKind.Document && head.StartsWith("#!"u8) ? FileKind.Script : byName;
    }

    /// <summary>Whether an entry of an archive is worth unpacking, judged by its name. Programs often have no extension here.</summary>
    public static bool MayMatter(string name)
    {
        var extension = Path.GetExtension(name);
        return FromName(name) != FileKind.Other || !IsBulkData(name) && (extension.Length is 0 or > 8 || DisguiseExtensions.Contains(extension)
            || extension is ".so" or ".bin" or ".out" or ".elf" or ".x86" or ".arm" or ".AppImage" || int.TryParse(extension.AsSpan(1), out _));
    }

    /// <summary>A program can hide behind any name, so data files are only passed over while they cannot be run.</summary>
    public static bool NotWorthOpening(string path) => IsBulkData(path) && Storage.Posix.Look(path) is { } file && (file.Mode & 0x49) == 0;
}
