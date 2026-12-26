namespace AntiVirs.Core.Privacy;

public static partial class DocumentRules
{
    /// <summary>What <see cref="FileInterest.Secret"/> covers, in words.</summary>
    public const string SecretNames = "瀏覽器密碼、SSH 或 GPG 金鑰等憑證檔案";

    /// <summary>Folders of programs, caches and packages. Text files there are not the user's documents.</summary>
    private static readonly string[] NotPersonal =
    [
        "/.cache/", "/.config/", "/.local/share/", "/.local/state/", "/.local/lib/", "/node_modules/", "/site-packages/", "/dist-packages/", "/.venv/", "/venv/", "/.git/",
        "/.vscode", "/.cargo/", "/.rustup/", "/.npm/", "/.nuget/", "/.var/app/", "/snap/", "/opt/", "/var/", "/usr/local/", "/.mozilla/", "/.thunderbird/",
    ];

    private static readonly string[] Ssh = ["ssh", "ssh-agent", "ssh-add", "ssh-keygen", "scp", "sftp", "sshd", "sshd-session", "gnome-keyring-daemon", "gcr-ssh-agent", "git"];

    /// <summary>Folders with passwords and keys, and the programs they belong to.</summary>
    private static readonly (string Folder, string[] Owners)[] SecretFolders =
    [
        ("/google-chrome", ["chrome"]), ("/chromium/", ["chrome", "chromium"]), ("/microsoft-edge", ["msedge"]), ("/BraveSoftware/", ["brave"]),
        ("/vivaldi/", ["vivaldi-bin"]), ("/opera/", ["opera"]), ("/.mozilla/firefox/", ["firefox", "firefox-bin", "firefox-esr"]), ("/mozilla/firefox/", ["firefox", "firefox-bin", "firefox-esr"]),
        ("/.thunderbird/", ["thunderbird", "thunderbird-bin"]), ("/.ssh/", Ssh),
        ("/.gnupg/", ["gpg", "gpg2", "gpg-agent", "gpgsm", "keyboxd", "scdaemon", "dirmngr", "gpgv", "gpg-connect-agent"]),
        ("/.local/share/keyrings/", ["gnome-keyring-daemon", "ksecretd"]), ("/.password-store/", ["pass", "gpg"]),
    ];

    /// <summary>Programs that run somebody else's script or send whatever they are told to.</summary>
    private static readonly HashSet<string> Hosts = new(StringComparer.Ordinal)
    {
        "sh", "bash", "dash", "zsh", "ksh", "fish", "busybox", "python", "perl", "ruby", "node", "nodejs", "php", "lua", "java", "curl", "wget", "nc", "ncat", "nc.openbsd", "nc.traditional",
        "socat", "openssl", "ftp", "tclsh", "gjs", "deno", "bun",
    };

    /// <summary>"python3.13" and "php8.4" to the name without the version.</summary>
    private static string HostName(string program) => Path.GetFileName(program) is var name && name.TrimEnd('0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '.') is { Length: > 0 } plain ? plain : name;
}
