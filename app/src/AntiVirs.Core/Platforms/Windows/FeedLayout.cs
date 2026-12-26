using AntiVirs.Core.Scanning;
using AntiVirs.Core.Vulnerabilities;

namespace AntiVirs.Core.Updates;

/// <summary>Which files of the feed this system uses.</summary>
internal static class FeedLayout
{
    public const string Folder = "";
    public static IReadOnlyList<string> Files(ICollection<string> offered) => ["vulndb.json.gz", "catalog.json", "rules.json"];

    public static void Validate(string name, byte[] bytes)
    {
        switch (name)
        {
            case "vulndb.json.gz": VulnerabilityDatabase.Parse(new MemoryStream(bytes)); break;
            case "catalog.json": Catalog.Parse(bytes); break;
            case "rules.json": RuleSet.Parse(bytes); break;
        }
    }
}
