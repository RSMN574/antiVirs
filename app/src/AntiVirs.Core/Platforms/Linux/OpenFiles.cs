using System.Globalization;

namespace AntiVirs.Core.Privacy;

/// <summary>Lists the files a program holds open for reading, by name. Nothing is opened.</summary>
public static class OpenFiles
{
    public static List<string> Of(int processId)
    {
        var files = new List<string>();
        foreach (var (number, target) in Links(processId))
        {
            if (!target.StartsWith('/') || target.StartsWith("/dev/", StringComparison.Ordinal) || target.StartsWith("/proc/", StringComparison.Ordinal)) continue;
            if (IsReading(processId, number)) files.Add(target);
        }
        return files;
    }

    /// <summary>What each open handle of a process refers to. Empty for programs of other users.</summary>
    internal static IEnumerable<(string Number, string Target)> Links(int processId)
    {
        var links = new List<(string, string)>();
        try
        {
            foreach (var link in new DirectoryInfo($"/proc/{processId}/fd").EnumerateFileSystemInfos())
                if (link.LinkTarget is { } target) links.Add((link.Name, target));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }     // it ended, or is not ours
        return links;
    }

    private static bool IsReading(int processId, string number)
    {
        try
        {
            foreach (var line in File.ReadLines($"/proc/{processId}/fdinfo/{number}"))
                if (line.StartsWith("flags:", StringComparison.Ordinal)) return (Convert.ToInt64(line[6..].Trim(), 8) & 3) != 1;        // 1: write only
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or FormatException) { }
        return false;
    }
}
