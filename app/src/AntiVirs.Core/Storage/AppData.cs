using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace AntiVirs.Core.Storage;

/// <summary>Where the app keeps its own files, and safe ways to write them.</summary>
public sealed class AppData
{
    public static readonly JsonSerializerOptions Json = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        Converters = { new JsonStringEnumConverter() },
    };

    public AppData(string root)
    {
        Root = Path.GetFullPath(root);
        Directory.CreateDirectory(Root);
    }

    public static AppData Default() => new(Environment.GetEnvironmentVariable("ANTIVIRS_DATA") is { Length: > 0 } custom
        ? custom
        : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "antiVirs"));

    public string Root { get; }
    public string FeedDirectory => Path.Combine(Root, "feed");
    public string QuarantineDirectory => Path.Combine(Root, "quarantine");
    public string SettingsFile => Path.Combine(Root, "settings.json");
    public string AllowListFile => Path.Combine(Root, "allowlist.json");
    public string HistoryFile => Path.Combine(Root, "history.jsonl");
    public string MalwareHashFile => Path.Combine(Root, "malware-hashes.txt");
    public string LogFile => Path.Combine(Root, "app.log");

    /// <summary>Write to a temporary file and swap it in, so a crash never leaves half a file.</summary>
    public static void WriteAtomic(string path, ReadOnlySpan<byte> data)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var temp = path + "." + Guid.NewGuid().ToString("N")[..8] + ".tmp";
        try
        {
            using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write))
            {
                stream.Write(data);
                stream.Flush(flushToDisk: true);
            }
            File.Move(temp, path, overwrite: true);
        }
        catch
        {
            File.Delete(temp);
            throw;
        }
    }

    public static void Save<T>(string path, T value) => WriteAtomic(path, JsonSerializer.SerializeToUtf8Bytes(value, Json));

    public static T? Load<T>(string path) where T : class
    {
        try { return JsonSerializer.Deserialize<T>(File.ReadAllBytes(path), Json); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or JsonException) { return null; }
    }

    private static readonly Lock LogGate = new();

    public void Log(string message)
    {
        try
        {
            lock (LogGate)
            {
                var info = new FileInfo(LogFile);
                if (info.Exists && info.Length > 2_000_000) File.Move(LogFile, LogFile + ".old", overwrite: true);
                File.AppendAllText(LogFile, $"{DateTimeOffset.Now:yyyy-MM-dd HH:mm:ss zzz} {message}{Environment.NewLine}");
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { /* logging must never break the app */ }
    }
}
