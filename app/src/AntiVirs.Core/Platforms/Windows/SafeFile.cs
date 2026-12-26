namespace AntiVirs.Core.Scanning;

/// <summary>Opening files without disturbing the programs that use them.</summary>
public static class SafeFile
{
    /// <param name="skip">Why the file should not be read, when null is returned.</param>
    public static Stream? OpenRead(string path, out string? skip)
    {
        skip = null;
        return new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1, FileOptions.SequentialScan);
    }

    public static bool IsBeingWritten(string path)
    {
        try
        {
            using var _ = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
            return false;
        }
        catch (IOException e) { return (e.HResult & 0xFFFF) is 32 or 33; }
        catch (UnauthorizedAccessException) { return false; }
    }

    /// <summary>Windows marks downloads with the zone they came from.</summary>
    public static bool FromInternet(string path)
    {
        try
        {
            using var reader = new StreamReader(path + ":Zone.Identifier");
            for (var i = 0; i < 20 && reader.ReadLine() is { } line; i++)
                if (line.StartsWith("ZoneId=", StringComparison.OrdinalIgnoreCase)) return line.AsSpan(7).Trim() is "3" or "4";
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException) { }
        return false;
    }

    /// <summary>Windows has no limit on watched folders.</summary>
    public static bool IsWatchLimit(Exception error) => false;
}
