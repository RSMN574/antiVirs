namespace AntiVirs.Core.Storage;

public sealed record AllowedFile(string Sha256, string Name, DateTimeOffset Added);

/// <summary>Files the user said are safe, by content. A changed file is checked again.</summary>
public sealed class AllowList(AppData data)
{
    private readonly Lock gate = new();
    private readonly List<AllowedFile> items = AppData.Load<List<AllowedFile>>(data.AllowListFile) ?? [];

    public IReadOnlyList<AllowedFile> Items { get { lock (gate) return [.. items]; } }

    public bool Contains(string sha256)
    {
        lock (gate) return items.Any(i => i.Sha256.Equals(sha256, StringComparison.OrdinalIgnoreCase));
    }

    public void Add(string sha256, string name)
    {
        lock (gate)
        {
            if (items.Any(i => i.Sha256.Equals(sha256, StringComparison.OrdinalIgnoreCase))) return;
            items.Add(new AllowedFile(sha256.ToLowerInvariant(), name, DateTimeOffset.Now));
            AppData.Save(data.AllowListFile, items);
        }
    }

    public void Remove(string sha256)
    {
        lock (gate)
        {
            if (items.RemoveAll(i => i.Sha256.Equals(sha256, StringComparison.OrdinalIgnoreCase)) > 0)
                AppData.Save(data.AllowListFile, items);
        }
    }
}
