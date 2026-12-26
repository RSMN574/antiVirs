using System.Text;

namespace AntiVirs.Core.Scanning;

/// <summary>
/// The checksums Debian packages list for their files. They catch accidents and simple tampering. Someone who is
/// already administrator can change them too, so a match never ends a check.
/// </summary>
internal sealed class DpkgDatabase(string folder = "/var/lib/dpkg")
{
    public static DpkgDatabase System { get; } = new();

    private sealed record Content(DateTime Stamp, Dictionary<ulong, (UInt128 Md5, int Package)> Files, List<string> Packages);

    private readonly Lock gate = new();
    private volatile Content? content;
    private readonly bool merged = new DirectoryInfo("/bin").LinkTarget is not null;

    public bool Available => Directory.Exists(Path.Combine(folder, "info"));

    /// <summary>The package a file came from and the checksum it had. Null when no package lists it.</summary>
    public (string Package, UInt128 Md5)? Find(string path)
    {
        if (!Available || path.Length < 2) return null;
        var c = Load();
        return c.Files.TryGetValue(Key(Encoding.UTF8.GetBytes(Normal(path[1..]))), out var hit) ? (c.Packages[hit.Package], hit.Md5) : null;
    }

    private string Normal(string path) => merged && (path.StartsWith("bin/") || path.StartsWith("sbin/") || path.StartsWith("lib")
        && path.IndexOf('/') is > 0 and < 7) ? "usr/" + path : path;

    private Content Load()
    {
        var stamp = File.GetLastWriteTimeUtc(Path.Combine(folder, "status"));
        if (content is { } current && current.Stamp == stamp) return current;
        lock (gate)
        {
            if (content is { } other && other.Stamp == stamp) return other;
            var files = new Dictionary<ulong, (UInt128, int)>(1 << 16);
            var packages = new List<string>();
            foreach (var list in Directory.EnumerateFiles(Path.Combine(folder, "info"), "*.md5sums"))
            {
                packages.Add(Path.GetFileNameWithoutExtension(list).Split(':')[0]);
                try
                {
                    foreach (var line in File.ReadLines(list))
                    {
                        if (line.Length < 35 || !UInt128.TryParse(line.AsSpan(0, 32), global::System.Globalization.NumberStyles.AllowHexSpecifier, null, out var md5)) continue;
                        files[Key(Encoding.UTF8.GetBytes(Normal(line[34..])))] = (md5, packages.Count - 1);
                    }
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
            }
            return content = new(stamp, files, packages);
        }
    }

    /// <summary>FNV-1a. Keeping the hash instead of the path takes a tenth of the memory.</summary>
    private static ulong Key(ReadOnlySpan<byte> path)
    {
        var hash = 14695981039346656037UL;
        foreach (var b in path) hash = (hash ^ b) * 1099511628211UL;
        return hash;
    }
}
