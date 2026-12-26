namespace AntiVirs.Core.Storage;

public static partial class PathRules
{
    public const StringComparison Comparison = StringComparison.Ordinal;
    public static StringComparer Comparer => StringComparer.Ordinal;

    /// <summary>Files that hold passwords, cookies, keys or tokens. The app never opens them.</summary>
    private static readonly HashSet<string> SecretFiles = new(StringComparer.Ordinal)
    {
        "Login Data", "Login Data For Account", "Cookies", "Web Data", "Local State", "logins.json", "key3.db", "key4.db", "cookies.sqlite", "signons.sqlite",
        ".netrc", ".pgpass", ".my.cnf", ".git-credentials", ".pass", ".username", ".id", "wallet.dat", "shadow", "shadow-", "gshadow", "gshadow-",
    };

    private static readonly HashSet<string> OpenSshFiles = new(StringComparer.Ordinal) { "config", "known_hosts", "known_hosts.old", "authorized_keys", "environment", "rc" };

    private static readonly string[] SystemFolders =
        ["/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/boot", "/etc", "/snap", "/proc", "/sys", "/dev", "/var/lib/dpkg", "/var/lib/snapd", "/var/lib/flatpak"];

    /// <summary>Folders only the administrator can write to. /usr/local and /opt hold what was installed by hand, so they do not count.</summary>
    public static bool IsSystemPath(string path) => SystemFolders.Any(f => IsUnder(path, f)) && !IsUnder(path, "/usr/local") && !IsUnder(path, "/dev/shm");

    public static bool IsSecretStore(string path)
    {
        var name = Path.GetFileName(path);
        if (SecretFiles.Contains(name)) return true;
        if (path.Contains("/.ssh/", Comparison)) return !name.EndsWith(".pub", Comparison) && !OpenSshFiles.Contains(name);
        return path.Contains("/.gnupg/", Comparison) || path.Contains("/.local/share/keyrings/", Comparison) || path.Contains("/.password-store/", Comparison)
            || path.EndsWith("/.aws/credentials", Comparison) || path.EndsWith("/.docker/config.json", Comparison) || path.EndsWith("/.kube/config", Comparison)
            || path.EndsWith("/.config/gh/hosts.yml", Comparison);
    }

    public static bool IsCloudOnly(FileAttributes attributes) => false;
}
