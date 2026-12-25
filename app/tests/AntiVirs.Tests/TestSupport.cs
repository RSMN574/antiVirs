using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using AntiVirs.Core.Scanning;
using AntiVirs.Core.Storage;

namespace AntiVirs.Tests;

/// <summary>A scratch folder plus a scanner wired to it. AMSI is off so tests do not depend on the PC's antivirus.</summary>
public sealed class Sandbox : IDisposable
{
    // Not below %TEMP%: that location is itself a signal for the heuristics.
    public string Root { get; } = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "sandbox", Guid.NewGuid().ToString("N")));
    public AppData Data { get; }
    public Settings Settings { get; } = new() { UseDefender = false };
    public AllowList Allowed { get; }
    public HashStore Hashes { get; } = new();
    public FileScanner Scanner { get; }

    public Sandbox()
    {
        Directory.CreateDirectory(Files);
        Data = new AppData(Path.Combine(Root, "data"));
        Allowed = new AllowList(Data);
        Scanner = new FileScanner(Hashes, Allowed, Settings, Data);
    }

    public string Files => Path.Combine(Root, "files");

    public string Write(string name, byte[] content)
    {
        var path = Path.Combine(Files, name);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllBytes(path, content);
        return path;
    }

    public string Write(string name, string content) => Write(name, Encoding.UTF8.GetBytes(content));

    /// <summary>A real but unsigned program: this test assembly.</summary>
    public static byte[] UnsignedPe { get; } = File.ReadAllBytes(typeof(Sandbox).Assembly.Location);

    public void MarkAsMalware(byte[] content, string name = "Test.Malware")
    {
        HashStore.Merge(Data, [(Hash(content), name)]);
        Hashes.Load(Data, Scanner.Rules);
    }

    public static string Hash(byte[] content) => Convert.ToHexStringLower(SHA256.HashData(content));

    public static byte[] Zip(params (string Name, byte[] Content)[] entries)
    {
        using var buffer = new MemoryStream();
        using (var zip = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
            foreach (var (name, content) in entries)
            {
                using var stream = zip.CreateEntry(name, CompressionLevel.Fastest).Open();
                stream.Write(content);
            }
        return buffer.ToArray();
    }

    public void Dispose()
    {
        try { Directory.Delete(Root, recursive: true); } catch (IOException) { } catch (UnauthorizedAccessException) { }
    }
}

public sealed class FakeWeb(Dictionary<string, byte[]> files) : HttpMessageHandler
{
    public List<string> Requests { get; } = [];

    protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancel)
    {
        var name = request.RequestUri!.Segments[^1];
        Requests.Add(name);
        return Task.FromResult(files.TryGetValue(name, out var body)
            ? new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(body) }
            : new HttpResponseMessage(HttpStatusCode.NotFound));
    }
}
