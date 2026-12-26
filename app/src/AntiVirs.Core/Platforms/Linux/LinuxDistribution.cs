namespace AntiVirs.Core.Vulnerabilities;

/// <param name="Key">Which list of fixes applies, for example "ubuntu-24.04". Null when there is none.</param>
/// <param name="Based">The system it is based on, when that is another one.</param>
public sealed record LinuxDistribution(string? Key, string Label, string? Based = null)
{
    private static readonly Dictionary<string, string> Ubuntu = new() { ["jammy"] = "22.04", ["noble"] = "24.04", ["resolute"] = "26.04" };
    private static readonly Dictionary<string, string> Debian = new() { ["bookworm"] = "12", ["trixie"] = "13", ["forky"] = "14" };

    public static LinuxDistribution Current { get; } = Read();

    private static LinuxDistribution Read()
    {
        foreach (var file in new[] { "/etc/os-release", "/usr/lib/os-release" })
        {
            try { return Parse(File.ReadLines(file)); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        }
        return new(null, "Linux");
    }

    internal static LinuxDistribution Parse(IEnumerable<string> lines)
    {
        var values = lines.Select(l => l.Split('=', 2)).Where(p => p.Length == 2).GroupBy(p => p[0].Trim()).ToDictionary(g => g.Key, g => g.Last()[1].Trim().Trim('"', '\''));
        string Get(string name) => values.GetValueOrDefault(name, "");
        var (id, version, label) = (Get("ID"), Get("VERSION_ID"), Get("PRETTY_NAME") is { Length: > 0 } pretty ? pretty : "Linux");
        if (id == "ubuntu" && version.Length > 0) return new("ubuntu-" + version, label);
        if (id == "debian")
            return version.Length > 0 ? new("debian-" + version, label)
                : new(Debian.TryGetValue(Get("VERSION_CODENAME"), out var number) ? "debian-" + number : "debian-sid", label);
        if (id == "kali") return new("debian-sid", label, "Debian sid");
        if (Ubuntu.TryGetValue(Get("UBUNTU_CODENAME"), out var ubuntu)) return new("ubuntu-" + ubuntu, label, "Ubuntu " + ubuntu);
        if (Debian.TryGetValue(Get("DEBIAN_CODENAME"), out var debian)) return new("debian-" + debian, label, "Debian " + debian);
        return new(null, label);
    }
}
