using AntiVirs.Core.Storage;

namespace AntiVirs.Core.Scanning;

/// <summary>SHA-256 to malware name: the bundled list plus hashes fetched with the user's abuse.ch key.</summary>
public sealed class HashStore
{
    private volatile Dictionary<string, string> hashes = new(StringComparer.OrdinalIgnoreCase);

    public int Count => hashes.Count;

    public string? Find(string sha256) => hashes.GetValueOrDefault(sha256);

    public void Load(AppData data, RuleSet rules)
    {
        var next = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (File.Exists(data.MalwareHashFile))
        {
            foreach (var line in File.ReadLines(data.MalwareHashFile))
            {
                var parts = line.Split('\t', 2);
                if (IsSha256(parts[0])) next[parts[0]] = parts.Length > 1 && parts[1].Length > 0 ? parts[1] : "MalwareBazaar";
            }
        }
        foreach (var (hash, name) in rules.Hashes) next[hash] = name;
        hashes = next;
    }

    /// <summary>Merge new hashes into the file on disk. Returns how many were new.</summary>
    public static int Merge(AppData data, IEnumerable<(string Hash, string Name)> added)
    {
        var all = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (File.Exists(data.MalwareHashFile))
            foreach (var line in File.ReadLines(data.MalwareHashFile))
                if (line.Split('\t', 2) is [{ } hash, .. var rest] && IsSha256(hash)) all[hash] = rest.Length > 0 ? rest[0] : "";
        var before = all.Count;
        foreach (var (hash, name) in added)
            if (IsSha256(hash)) all[hash.ToLowerInvariant()] = name.ReplaceLineEndings(" ").Replace('\t', ' ');
        var body = string.Join('\n', all.Select(p => p.Key + "\t" + p.Value));
        AppData.WriteAtomic(data.MalwareHashFile, System.Text.Encoding.UTF8.GetBytes(body));
        return all.Count - before;
    }

    public static bool IsSha256(string text) => text.Length == 64 && text.All(char.IsAsciiHexDigit);
}
