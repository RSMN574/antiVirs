using System.IO.Compression;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace AntiVirs.Core.Vulnerabilities;

/// <summary>An installed Debian package. Fixes are listed for the source package it was built from.</summary>
public sealed record DebianPackage(string Name, string Version, string Source, string SourceVersion)
{
    public static IReadOnlyList<DebianPackage> Installed(string status = "/var/lib/dpkg/status")
    {
        try { return Parse(File.ReadLines(status)); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return []; }
    }

    internal static IReadOnlyList<DebianPackage> Parse(IEnumerable<string> lines)
    {
        var packages = new List<DebianPackage>();
        string name = "", version = "", source = "", state = "";
        foreach (var line in lines.Append(""))
        {
            if (line.Length == 0)
            {
                if (name.Length > 0 && version.Length > 0 && state.EndsWith(" installed", StringComparison.Ordinal))
                {
                    // "Source: openssl (3.0.2-0ubuntu1)": the version is only there when it differs.
                    var cut = source.IndexOf(" (", StringComparison.Ordinal);
                    packages.Add(new(name, version, source.Length == 0 ? name : cut < 0 ? source : source[..cut], cut < 0 ? version : source[(cut + 2)..].TrimEnd(')')));
                }
                name = version = source = state = "";
            }
            else if (line.StartsWith("Package: ", StringComparison.Ordinal)) name = line[9..].Trim();
            else if (line.StartsWith("Version: ", StringComparison.Ordinal)) version = line[9..].Trim();
            else if (line.StartsWith("Source: ", StringComparison.Ordinal)) source = line[8..].Trim();
            else if (line.StartsWith("Status: ", StringComparison.Ordinal)) state = line[8..].Trim();
        }
        return packages;
    }

    public bool IsKernel => Source == "linux" || Source.StartsWith("linux-signed", StringComparison.Ordinal)
        || new[] { "linux-image-", "linux-headers-", "linux-modules-", "linux-tools-" }.Any(n => Name.StartsWith(n, StringComparison.Ordinal));
}

/// <summary>What a distribution fixed in which version. Made from its own security data, see feed/build_linux.py.</summary>
public sealed partial class LinuxVulnerabilities
{
    /// <param name="Binaries">The packages the version belongs to. Null when it is the version of the source package.</param>
    internal sealed record Fix(
        [property: JsonPropertyName("s")] string Source, [property: JsonPropertyName("b")] string[]? Binaries,
        [property: JsonPropertyName("f")] string Version, [property: JsonPropertyName("c")] string[] Cves, [property: JsonPropertyName("pro")] bool Pro = false);

    internal sealed record Kernel([property: JsonPropertyName("r")] string Release, [property: JsonPropertyName("f")] string Version, [property: JsonPropertyName("c")] string[] Cves);

    private sealed record FileDto(int Schema, string Distro, string? SupportedUntil, Dictionary<string, CveRecord> Cves, Fix[] Fixes, Kernel[]? Kernels, Dictionary<string, int>? Open);

    private readonly FileDto file;

    private LinuxVulnerabilities(FileDto file) => this.file = file;

    public static LinuxVulnerabilities Parse(Stream gzip)
    {
        using var json = new GZipStream(gzip, CompressionMode.Decompress);
        var file = JsonSerializer.Deserialize<FileDto>(json, JsonSerializerOptions.Web) ?? throw new JsonException("empty database");
        if (file.Schema != 1 || file.Cves is null || file.Fixes is not { Length: > 0 }) throw new JsonException($"unusable database, schema {file.Schema}");
        return new(file);
    }

    private sealed class Hit
    {
        public readonly SortedSet<string> Packages = new(StringComparer.Ordinal);
        public readonly HashSet<string> Cves = [];
        public string Version = "", Fixed = "";
        public bool Pro = true, Restart;
    }

    /// <param name="release">The running kernel, as "uname -r" gives it.</param>
    public VulnerabilityReport Check(IReadOnlyList<DebianPackage> installed, LinuxDistribution distribution, string release, DateOnly today)
    {
        var bySource = installed.Where(p => !p.IsKernel).ToLookup(p => p.Source);
        var byName = installed.Where(p => !p.IsKernel).GroupBy(p => p.Name).ToDictionary(g => g.Key, g => g.First());
        var hits = new Dictionary<string, Hit>();
        void Add(string source, string package, string version, Fix fix)
        {
            if (!hits.TryGetValue(source, out var hit)) hits[source] = hit = new() { Version = version, Fixed = fix.Version };
            hit.Packages.Add(package);
            hit.Cves.UnionWith(fix.Cves);
            hit.Pro &= fix.Pro;
            if (DebianVersion.Compare(fix.Version, hit.Fixed) > 0) hit.Fixed = fix.Version;
        }
        foreach (var fix in file.Fixes)
        {
            if (fix.Binaries is null)
            {
                if (fix.Source == "linux") continue;
                foreach (var p in bySource[fix.Source]) if (DebianVersion.Compare(p.SourceVersion, fix.Version) < 0) Add(fix.Source, p.Name, p.SourceVersion, fix);
            }
            else
                foreach (var name in fix.Binaries)
                    if (byName.TryGetValue(name, out var p) && DebianVersion.Compare(p.Version, fix.Version) < 0) Add(fix.Source, name, p.Version, fix);
        }
        var kernelKnown = CheckKernel(installed, release, hits);

        var affected = hits.Select(h => Describe(h.Key, h.Value)).OfType<AffectedSoftware>()
            .OrderByDescending(a => a.Priority).ThenByDescending(a => a.ExploitedCount)
            .ThenByDescending(a => a.Vulnerabilities.Max(v => v.Record.Epss ?? 0)).ThenByDescending(a => a.Vulnerabilities.Count).ToList();

        var known = file.Fixes.Select(f => f.Source).Concat(file.Open?.Keys.AsEnumerable() ?? []).ToHashSet();
        var listed = file.Fixes.SelectMany(f => f.Binaries ?? []).ToHashSet();
        var recognised = installed.Count(p => known.Contains(p.Source) || listed.Contains(p.Name));
        var open = file.Open is null ? 0 : bySource.Sum(s => file.Open.GetValueOrDefault(s.Key));

        var notes = new List<string>();
        var ended = DateOnly.TryParseExact(file.SupportedUntil, "yyyy-MM-dd", out var until) && until < today;
        if (ended) notes.Add($"{distribution.Label} 的一般支援已在 {until:yyyy-MM-dd} 結束，新的漏洞可能不再修補，也不會列在這裡。請升級到新版本。");
        if (distribution.Based is { } based) notes.Add($"{distribution.Label} 使用 {based} 的資料比對。它自行修改的套件可能不準確。");
        if (!kernelKnown) notes.Add($"執行中的核心 {release} 不是由套件安裝的，無法判斷它的漏洞。");
        if (open > 0) notes.Add($"另外有 {open:N0} 個漏洞，{(file.Distro.StartsWith("debian") ? "Debian" : "發行版")} 還沒有提供修正版本，更新也無法修補。");
        var latest = file.Cves.Where(c => c.Value.KevAdded is not null).OrderByDescending(c => c.Value.KevAdded, StringComparer.Ordinal).Take(20).Select(c => new Vulnerability(c.Key, c.Value)).ToList();
        return new(DateTimeOffset.Now, installed.Count, recognised, 0, null, affected, latest, notes.Count == 0 ? null : string.Join("\n", notes), Reliable: !ended);
    }

    /// <summary>Only the kernel that is running counts. Older ones stay installed after an update. False when nothing is known about it.</summary>
    private bool CheckKernel(IReadOnlyList<DebianPackage> installed, string release, Dictionary<string, Hit> hits)
    {
        if (installed.FirstOrDefault(p => p.Name == "linux-image-" + release || p.Name == "linux-image-unsigned-" + release) is not { } running) return false;
        var newest = installed.Where(p => p.Name.StartsWith("linux-image-", StringComparison.Ordinal) && p.Name.Length > 12 && char.IsAsciiDigit(p.Name[12]))
            .Select(p => p.Version).Aggregate(running.Version, (a, b) => DebianVersion.Compare(b, a) > 0 ? b : a);
        // The signed image is built from "linux-signed-amd64 (6.12.57+1)". Only its own version, 6.12.57-1, is written like the fixes.
        var hit = new Hit { Version = release, Pro = false };
        hit.Packages.Add(running.Name);
        void Add(string version, string[] cves)
        {
            hit.Cves.UnionWith(cves);
            if (hit.Fixed.Length == 0 || DebianVersion.Compare(version, hit.Fixed) > 0) hit.Fixed = version;
        }
        foreach (var fix in file.Fixes)
            if (fix is { Source: "linux", Binaries: null } && DebianVersion.Compare(running.Version, fix.Version) < 0) Add(fix.Version, fix.Cves);
        var number = KernelNumber().Match(release).Value;
        var fromReleases = false;
        foreach (var kernel in file.Kernels ?? [])
        {
            if (!Regex.IsMatch(release, "^(" + kernel.Release + ")$", RegexOptions.CultureInvariant, TimeSpan.FromSeconds(1))) continue;
            fromReleases = true;
            if (DebianVersion.Compare(number, kernel.Version) < 0) Add(kernel.Version, kernel.Cves);
        }
        if (hit.Cves.Count > 0)
        {
            if (fromReleases) newest = installed.Select(p => p.Name).Where(n => n.StartsWith("linux-image-", StringComparison.Ordinal)).Select(n => KernelNumber().Match(n).Value)
                .Where(n => n.Length > 0).Aggregate(number, (a, b) => DebianVersion.Compare(b, a) > 0 ? b : a);
            hit.Restart = DebianVersion.Compare(newest, hit.Fixed) >= 0;
            hits["linux"] = hit;
        }
        return true;
    }

    private AffectedSoftware? Describe(string source, Hit hit)
    {
        var vulnerabilities = hit.Cves.Where(file.Cves.ContainsKey).Select(id => new Vulnerability(id, file.Cves[id]))
            .OrderByDescending(v => v.Priority).ThenByDescending(v => v.Record.Epss ?? 0).ThenByDescending(v => v.Record.Cvss ?? 0).ToList();
        if (vulnerabilities.Count == 0) return null;
        var isKernel = source == "linux";
        var packages = string.Join("、", hit.Packages.Take(6)) + (hit.Packages.Count > 6 ? $"，以及另外 {hit.Packages.Count - 6} 個" : "");
        var note = isKernel ? hit.Restart ? "已經安裝修正過的核心，重新開機後就會生效。" : "更新後需要重新開機。"
            : $"安裝的套件：{packages}" + (hit.Pro ? "。修正版本由 Ubuntu Pro 提供，個人可以免費申請。" : "");
        var command = isKernel ? hit.Restart ? null : "sudo apt update && sudo apt full-upgrade"
            : "sudo apt update && sudo apt install --only-upgrade " + string.Join(' ', hit.Packages);
        return new(isKernel ? "Linux 核心" : source, hit.Version, hit.Fixed, null, vulnerabilities, note, command);
    }

    [GeneratedRegex(@"\d+\.\d+\.\d+(-\d+)?")]
    private static partial Regex KernelNumber();
}
