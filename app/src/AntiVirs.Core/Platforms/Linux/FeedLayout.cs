using AntiVirs.Core.Scanning;
using AntiVirs.Core.Vulnerabilities;

namespace AntiVirs.Core.Updates;

/// <summary>Which files of the feed this system uses.</summary>
internal static class FeedLayout
{
    public const string Folder = "linux/";

    public static string? Database => LinuxDistribution.Current.Key is { } key ? key + ".json.gz" : null;

    /// <param name="offered">What the feed has. A distribution it does not cover still gets the rules.</param>
    public static IReadOnlyList<string> Files(ICollection<string> offered) => Database is { } file && offered.Contains(file) ? [file, "rules.json"] : ["rules.json"];

    public static void Validate(string name, byte[] bytes)
    {
        if (name == "rules.json") RuleSet.Parse(bytes);
        else LinuxVulnerabilities.Parse(new MemoryStream(bytes));
    }
}
