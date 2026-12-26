namespace AntiVirs.Core.Scanning;

public enum FileKind { Other, Pe, Script, Shortcut, Document, Archive, Package, Elf, Launcher }

public static partial class FileKinds
{
    private static readonly Dictionary<string, FileKind> ByExtension = Build();

    private static readonly HashSet<string> PeExtensions = new(StringComparer.OrdinalIgnoreCase)
        { ".exe", ".dll", ".scr", ".com", ".pif", ".cpl", ".sys", ".ocx" };

    /// <summary>Extensions that commonly hold a PE file without being executable by a double click.</summary>
    private static readonly HashSet<string> HarmlessPeExtensions = new(StringComparer.OrdinalIgnoreCase)
        { "", ".tmp", ".node", ".pyd", ".mui", ".ax", ".drv", ".efi", ".tlb", ".winmd", ".bin", ".dat", ".bak", ".old", ".new",
          ".rll", ".xll", ".api", ".8bf", ".aex", ".vst3", ".flt", ".plugin", ".addon", ".addin", ".ime", ".acm", ".tsp", ".wll", ".lib", ".so" };

    /// <summary>Kinds that only matter on this system.</summary>
    static partial void AddNative(Action<FileKind, string> add);

    private static Dictionary<string, FileKind> Build()
    {
        var map = new Dictionary<string, FileKind>(StringComparer.OrdinalIgnoreCase);
        void Add(FileKind kind, string list) { foreach (var e in list.Split(' ')) map[e] = kind; }
        Add(FileKind.Pe, ".exe .dll .scr .com .pif .cpl .sys .ocx");
        Add(FileKind.Script, ".ps1 .psm1 .vbs .vbe .js .jse .wsf .wsh .hta .bat .cmd .py .pyw .reg .sct");
        Add(FileKind.Shortcut, ".lnk .url");
        Add(FileKind.Document, ".doc .docm .docx .dot .dotm .xls .xlsm .xlsx .xlam .xlsb .ppt .pptm .pptx .rtf .pdf .one .chm");
        Add(FileKind.Archive, ".zip .jar .nupkg .appx .msix .crx .vsix");
        Add(FileKind.Package, ".msi .msp .iso .img .vhd .vhdx .rar .7z .cab .gz .xz");
        AddNative(Add);
        return map;
    }

    public static FileKind FromName(string name) => ByExtension.GetValueOrDefault(Path.GetExtension(name));

    public static FileKind Detect(string name, ReadOnlySpan<byte> head)
    {
        if (LooksLikePe(head)) return FileKind.Pe;
        var kind = FromName(name);
        return DetectNative(head, kind == FileKind.Pe ? FileKind.Other : kind);     // named .exe but not a program
    }

    public static bool LooksLikePe(ReadOnlySpan<byte> head) => head.Length >= 64 && head[0] == 'M' && head[1] == 'Z';

    /// <summary>A program wearing the extension of a picture, document or text file.</summary>
    public static bool IsDisguisedPe(string name)
    {
        var extension = Path.GetExtension(name);
        return !PeExtensions.Contains(extension) && !HarmlessPeExtensions.Contains(extension)
            && DisguiseExtensions.Contains(extension);
    }

    public static readonly HashSet<string> DisguiseExtensions = new(StringComparer.OrdinalIgnoreCase)
        { ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
          ".txt", ".rtf", ".csv", ".mp3", ".mp4", ".avi", ".mkv", ".mov", ".html", ".htm", ".json", ".xml" };

    /// <summary>Source code, fonts, sounds and the like. Numerous, never run by Windows, so not worth opening.</summary>
    private static readonly HashSet<string> BulkData = new((
        ".pyc .pyi .qml .qm .h .hpp .hh .c .cc .cpp .cs .java .kt .go .rs .ts .tsx .jsx .mjs .cjs .css .scss .less .map .md .rst .po .mo .pot " +
        ".webp .svg .ico .tga .dds .ttf .otf .woff .woff2 .ogg .wav .flac .m4a .fsb .glsl .hlsl .yml .yaml .toml .lock .log .etl .rpyc .rpa .rpym").Split(' '),
        StringComparer.OrdinalIgnoreCase);

    public static bool IsBulkData(string name) => BulkData.Contains(Path.GetExtension(name));

    public static bool RunsOnDoubleClick(string name) => Path.GetExtension(name).ToLowerInvariant() is
        ".exe" or ".scr" or ".com" or ".pif" or ".bat" or ".cmd" or ".vbs" or ".vbe" or ".js" or ".jse" or ".wsf" or ".hta" or ".lnk" or ".msi" or ".ps1" or ".jar";
}
