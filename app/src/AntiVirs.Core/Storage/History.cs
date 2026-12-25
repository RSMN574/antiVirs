using System.Text.Json;

namespace AntiVirs.Core.Storage;

public sealed record HistoryEntry(DateTimeOffset Time, string Kind, string Title, string Detail);

/// <summary>Append-only record of what the app found and did.</summary>
public sealed class History(AppData data)
{
    private readonly Lock gate = new();
    private static readonly JsonSerializerOptions Line = new(AppData.Json) { WriteIndented = false };

    public event Action<HistoryEntry>? Added;

    public void Add(string kind, string title, string detail = "")
    {
        var entry = new HistoryEntry(DateTimeOffset.Now, kind, title, detail);
        try
        {
            lock (gate) File.AppendAllText(data.HistoryFile, JsonSerializer.Serialize(entry, Line) + "\n");
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { data.Log("history: " + e.Message); }
        Added?.Invoke(entry);
    }

    public IReadOnlyList<HistoryEntry> Latest(int count)
    {
        string[] lines;
        try { lock (gate) lines = File.Exists(data.HistoryFile) ? File.ReadAllLines(data.HistoryFile) : []; }
        catch (IOException) { return []; }
        var entries = new List<HistoryEntry>();
        for (var i = lines.Length - 1; i >= 0 && entries.Count < count; i--)
        {
            try { if (JsonSerializer.Deserialize<HistoryEntry>(lines[i], Line) is { } entry) entries.Add(entry); }
            catch (JsonException) { /* a line cut short by a crash */ }
        }
        return entries;
    }
}
