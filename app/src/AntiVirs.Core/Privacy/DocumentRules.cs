using AntiVirs.Core.Storage;

namespace AntiVirs.Core.Privacy;

public enum FileInterest { None, Document, Secret }

/// <summary>Which files matter when a program reads them. Decided from the path alone; no file is opened.</summary>
public static partial class DocumentRules
{
    private static readonly HashSet<string> Documents = new(StringComparer.OrdinalIgnoreCase)
    {
        ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".pdf", ".odt", ".ods", ".odp", ".rtf", ".csv", ".txt",
        ".eml", ".msg", ".pst", ".one", ".hwp", ".kdbx", ".ppk", ".pem", ".pfx", ".p12", ".wallet",
    };

    public static bool IsScriptHost(string program) => Hosts.Contains(HostName(program));

    public static FileInterest Classify(string program, string file)
    {
        if (PathRules.IsSecretStore(file))
        {
            foreach (var (folder, owners) in SecretFolders)
                if (file.Contains(folder, PathRules.Comparison))
                    return owners.Contains(Path.GetFileName(program), PathRules.Comparer) ? FileInterest.None : FileInterest.Secret;
            return FileInterest.None;                                       // many programs keep their own "Cookies"
        }
        if (!Documents.Contains(Path.GetExtension(file)) || PathRules.IsSystemPath(file)) return FileInterest.None;
        if (NotPersonal.Any(p => file.Contains(p, PathRules.Comparison))) return FileInterest.None;
        var folderOfProgram = Path.GetDirectoryName(program);               // a program's own readme or word list
        return folderOfProgram is { Length: > 3 } && PathRules.IsUnder(file, folderOfProgram) ? FileInterest.None : FileInterest.Document;
    }
}
