using System.Security.Cryptography;
using System.Text.Json;
using AntiVirs.Core.Scanning;
using AntiVirs.Core.Storage;
using AntiVirs.Core.Vulnerabilities;

namespace AntiVirs.Core.Updates;

public sealed record FeedFile(string Sha256, long Size);
public sealed record FeedCounts(int Cves, int Kev, int Products);
public sealed record FeedSources(string? Nvd, string? CveOrgDay, string? CveOrg, string? Kev, string? Epss);
public sealed record FeedManifest(int Schema, DateTimeOffset Generated, FeedCounts Counts, FeedSources Sources, Dictionary<string, FeedFile> Files);

public sealed record UpdateResult(bool Ok, bool Changed, string Message);

/// <summary>Downloads the feed. A file replaces the installed one only after its hash and content check out.</summary>
public sealed class FeedUpdater(AppData data, Settings settings, HttpClient http)
{
    public static readonly TimeSpan StaleAfter = TimeSpan.FromHours(24);
    private static readonly string[] Names = ["vulndb.json.gz", "catalog.json", "rules.json"];
    private const long MaxFile = 100L << 20, MaxManifest = 1 << 20;
    private readonly SemaphoreSlim single = new(1, 1);

    public FeedManifest? Installed => AppData.Load<FeedManifest>(ManifestPath);

    private string ManifestPath => Path.Combine(data.FeedDirectory, "manifest.json");
    public string PathOf(string name) => Path.Combine(data.FeedDirectory, name);

    public static HttpClient CreateClient() => new(new SocketsHttpHandler { AutomaticDecompression = System.Net.DecompressionMethods.All })
    {
        Timeout = TimeSpan.FromMinutes(5),
        DefaultRequestHeaders = { { "User-Agent", "antiVirs-updater/2.0" } },
    };

    public async Task<UpdateResult> UpdateAsync(CancellationToken cancel = default)
    {
        await single.WaitAsync(cancel);
        try
        {
            var root = new Uri(settings.FeedUrl.EndsWith('/') ? settings.FeedUrl : settings.FeedUrl + "/");
            if (root.Scheme != Uri.UriSchemeHttps && !root.IsLoopback) return new(false, false, "更新來源必須使用 HTTPS。");
            var raw = await Download(new Uri(root, "manifest.json"), MaxManifest, cancel);
            var manifest = JsonSerializer.Deserialize<FeedManifest>(raw, AppData.Json);
            if (manifest?.Files is null || Names.Any(n => !manifest.Files.ContainsKey(n))) return new(false, false, "更新清單不完整。");
            if (manifest.Schema != 1) return new(false, false, "資料格式較新，請更新 antiVirs。");
            if (Installed is { } old && manifest.Generated < old.Generated) return new(true, false, "已是最新資料。");

            var fresh = new Dictionary<string, byte[]>();
            foreach (var name in Names)
            {
                var expected = manifest.Files[name];
                if (HashOnDisk(name) == expected.Sha256) continue;
                var bytes = await Download(new Uri(root, name), Math.Min(MaxFile, expected.Size), cancel);
                if (Convert.ToHexStringLower(SHA256.HashData(bytes)) != expected.Sha256) return new(false, false, "下載的資料驗證失敗，保留原有資料。");
                Validate(name, bytes);
                fresh[name] = bytes;
            }
            foreach (var (name, bytes) in fresh) AppData.WriteAtomic(PathOf(name), bytes);
            AppData.WriteAtomic(ManifestPath, raw);
            return new(true, fresh.Count > 0, fresh.Count > 0 ? "漏洞資料已更新。" : "已是最新資料。");
        }
        catch (OperationCanceledException) when (cancel.IsCancellationRequested) { throw; }
        catch (Exception e) when (e is HttpRequestException or IOException or JsonException or InvalidDataException or UriFormatException
            or OperationCanceledException or UnauthorizedAccessException or ArgumentException)
        {
            data.Log("feed update: " + e.Message);
            return new(false, false, e is HttpRequestException or OperationCanceledException ? "無法連線到更新來源，保留原有資料。" : "更新失敗，保留原有資料：" + e.Message);
        }
        finally { single.Release(); }
    }

    private static void Validate(string name, byte[] bytes)
    {
        switch (name)
        {
            case "vulndb.json.gz": VulnerabilityDatabase.Parse(new MemoryStream(bytes)); break;
            case "catalog.json": Catalog.Parse(bytes); break;
            case "rules.json": RuleSet.Parse(bytes); break;
        }
    }

    private string? HashOnDisk(string name)
    {
        try { using var stream = File.OpenRead(PathOf(name)); return Convert.ToHexStringLower(SHA256.HashData(stream)); }
        catch (IOException) { return null; }
    }

    private async Task<byte[]> Download(Uri uri, long limit, CancellationToken cancel) => await DownloadLimited(http, uri, limit, cancel);

    internal static async Task<byte[]> DownloadLimited(HttpClient http, Uri uri, long limit, CancellationToken cancel)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, uri);
        var (status, body) = await SendLimited(http, request, limit, cancel);
        return (int)status is >= 200 and < 300 ? body : throw new HttpRequestException($"HTTP {(int)status}", null, status);
    }

    internal static async Task<(System.Net.HttpStatusCode Status, byte[] Body)> SendLimited(HttpClient http, HttpRequestMessage request, long limit, CancellationToken cancel)
    {
        using var response = await http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, cancel);
        await using var stream = await response.Content.ReadAsStreamAsync(cancel);
        using var copy = new MemoryStream();
        var buffer = new byte[81920];
        int read;
        while ((read = await stream.ReadAsync(buffer, cancel)) > 0)
        {
            if (copy.Length + read > limit) throw new InvalidDataException("檔案比預期大");
            copy.Write(buffer, 0, read);
        }
        return (response.StatusCode, copy.ToArray());
    }

    // Loading falls back to what ships inside the app when a file on disk is missing or damaged.
    public RuleSet LoadRules() => LoadOr("rules.json", b => RuleSet.Parse(b), RuleSet.Bundled);
    public Catalog LoadCatalog() => LoadOr("catalog.json", b => Catalog.Parse(b), Catalog.Bundled);
    public VulnerabilityDatabase? LoadDatabase() => LoadOr<VulnerabilityDatabase?>("vulndb.json.gz", b => VulnerabilityDatabase.Parse(new MemoryStream(b)), () => null);

    private T LoadOr<T>(string name, Func<byte[], T> parse, Func<T> fallback)
    {
        try { return parse(File.ReadAllBytes(PathOf(name))); }
        catch (FileNotFoundException) { }
        catch (DirectoryNotFoundException) { }
        catch (Exception e) when (e is IOException or JsonException or InvalidDataException or ArgumentException or UnauthorizedAccessException)
        {
            data.Log($"feed file {name}: {e.Message}");
        }
        return fallback();
    }
}
