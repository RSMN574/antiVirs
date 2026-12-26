namespace AntiVirs.Core.Privacy;

public static partial class DocumentRules
{
    /// <summary>What <see cref="FileInterest.Secret"/> covers, in words.</summary>
    public const string SecretNames = "瀏覽器的密碼或 Cookie 檔案";

    /// <summary>Folders of programs, caches and packages. Text files there are not the user's documents.</summary>
    private static readonly string[] NotPersonal =
    [
        @"\appdata\", @"\node_modules\", @"\site-packages\", @"\.venv\", @"\venv\", @"\.git\", @"\programdata\", @"\$recycle.bin\",
        @"\program files\", @"\program files (x86)\", @"\.cache\", @"\.nuget\", @"\.vscode\",
    ];

    /// <summary>Browser profile folders and the programs they belong to.</summary>
    private static readonly (string Folder, string[] Owners)[] SecretFolders =
    [
        (@"\google\chrome\user data\", ["chrome.exe"]), (@"\microsoft\edge\user data\", ["msedge.exe"]),
        (@"\bravesoftware\brave-browser\user data\", ["brave.exe"]), (@"\vivaldi\user data\", ["vivaldi.exe"]),
        (@"\opera software\", ["opera.exe"]), (@"\chromium\user data\", ["chrome.exe", "chromium.exe"]),
        (@"\mozilla\firefox\profiles\", ["firefox.exe"]), (@"\thunderbird\profiles\", ["thunderbird.exe"]),
    ];

    /// <summary>Signed programs that run somebody else's script. Their signature says nothing about the script.</summary>
    private static readonly HashSet<string> Hosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe", "msbuild.exe",
        "python.exe", "pythonw.exe", "node.exe", "java.exe", "javaw.exe", "curl.exe", "certutil.exe", "bitsadmin.exe", "ftp.exe",
        "installutil.exe", "autoit3.exe", "wmic.exe",
    };

    private static string HostName(string program) => Path.GetFileName(program);
}
