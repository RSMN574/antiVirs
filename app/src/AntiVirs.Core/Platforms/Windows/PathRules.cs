namespace AntiVirs.Core.Storage;

public static partial class PathRules
{
    public const StringComparison Comparison = StringComparison.OrdinalIgnoreCase;
    public static StringComparer Comparer => StringComparer.OrdinalIgnoreCase;

    private static readonly string Windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);

    /// <summary>Databases that hold passwords, cookies or tokens. The app never opens them.</summary>
    private static readonly HashSet<string> SecretFiles = new(StringComparer.OrdinalIgnoreCase)
    {
        "Login Data", "Login Data For Account", "Cookies", "Web Data", "Local State", "logins.json", "key3.db", "key4.db",
        "cookies.sqlite", "signons.sqlite", ".pass", ".username", ".id",
    };

    /// <summary>Part of Windows itself. Windows\Temp is writable by every user, so it does not count.</summary>
    public static bool IsSystemPath(string path) => IsUnder(path, Windows) && !IsUnder(path, Path.Combine(Windows, "Temp"));

    public static bool IsSecretStore(string path) => SecretFiles.Contains(Path.GetFileName(path));

    /// <summary>Reading one of these would make OneDrive download it.</summary>
    public static bool IsCloudOnly(FileAttributes attributes) =>
        ((int)attributes & (0x00400000 | 0x00040000 | (int)FileAttributes.Offline)) != 0;
}
