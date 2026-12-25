using AntiVirs.Core.Storage;

namespace AntiVirs.Core.Privacy;

public enum FileInterest { None, Document, BrowserSecret }

/// <summary>Which files matter when a program reads them. Decided from the path alone; no file is opened.</summary>
public static class DocumentRules
{
    private static readonly HashSet<string> Documents = new(StringComparer.OrdinalIgnoreCase)
    {
        ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".pdf", ".odt", ".ods", ".odp", ".rtf", ".csv", ".txt",
        ".eml", ".msg", ".pst", ".one", ".hwp", ".kdbx", ".ppk", ".pem", ".pfx", ".p12", ".wallet",
    };

    /// <summary>Folders of programs, caches and packages. Text files there are not the user's documents.</summary>
    private static readonly string[] NotPersonal =
    [
        @"\appdata\", @"\node_modules\", @"\site-packages\", @"\.venv\", @"\venv\", @"\.git\", @"\programdata\", @"\$recycle.bin\",
        @"\program files\", @"\program files (x86)\", @"\.cache\", @"\.nuget\", @"\.vscode\",
    ];

    /// <summary>Browser profile folders and the programs they belong to.</summary>
    private static readonly (string Folder, string[] Owners)[] Browsers =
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

    public static bool IsScriptHost(string program) => Hosts.Contains(Path.GetFileName(program));

    public static FileInterest Classify(string program, string file)
    {
        if (PathRules.IsSecretStore(file))
        {
            foreach (var (folder, owners) in Browsers)
                if (file.Contains(folder, StringComparison.OrdinalIgnoreCase))
                    return owners.Contains(Path.GetFileName(program), StringComparer.OrdinalIgnoreCase) ? FileInterest.None : FileInterest.BrowserSecret;
            return FileInterest.None;                                       // many programs keep their own "Cookies"
        }
        if (!Documents.Contains(Path.GetExtension(file)) || PathRules.IsWindowsPath(file)) return FileInterest.None;
        if (NotPersonal.Any(p => file.Contains(p, StringComparison.OrdinalIgnoreCase))) return FileInterest.None;
        var folderOfProgram = Path.GetDirectoryName(program);               // a program's own readme or word list
        return folderOfProgram is { Length: > 3 } && PathRules.IsUnder(file, folderOfProgram) ? FileInterest.None : FileInterest.Document;
    }
}
