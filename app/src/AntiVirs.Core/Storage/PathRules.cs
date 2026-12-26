namespace AntiVirs.Core.Storage;

public static partial class PathRules
{
    public static bool IsUnder(string path, string root)
    {
        if (string.IsNullOrWhiteSpace(root)) return false;
        try
        {
            var full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
            var top = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root));
            return full.Equals(top, Comparison) || full.StartsWith(Path.EndsInDirectorySeparator(top) ? top : top + Path.DirectorySeparatorChar, Comparison);
        }
        catch (Exception e) when (e is ArgumentException or NotSupportedException or PathTooLongException) { return false; }
    }
}
