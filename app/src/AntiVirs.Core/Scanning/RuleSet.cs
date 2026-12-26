using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace AntiVirs.Core.Scanning;

/// <summary>Known hashes and content rules, from the updatable rules.json.</summary>
public sealed class RuleSet
{
    private sealed record HashDto(string Sha256, string Name);
    private sealed record GroupDto(int Min, string[] Any);
    private sealed record RuleDto(string Id, string Name, string Verdict, int Score, string[] Types, GroupDto[] Groups);
    private sealed record FileDto(int Schema, string Version, HashDto[] Hashes, RuleDto[] Rules);

    private sealed record Group(int Min, Regex[] Any);
    private sealed record Rule(string Id, string Name, bool Malicious, int Score, HashSet<string> Types, Group[] Groups);

    public sealed record Match(string Id, string Name, bool Malicious, int Score);

    private readonly Rule[] rules;

    private RuleSet(string version, Dictionary<string, string> hashes, Rule[] rules)
    {
        Version = version;
        Hashes = hashes;
        this.rules = rules;
    }

    public string Version { get; }
    public IReadOnlyDictionary<string, string> Hashes { get; }
    public int RuleCount => rules.Length;

    /// <summary>Throws when the file is not usable, so a bad update is never installed.</summary>
    public static RuleSet Parse(ReadOnlySpan<byte> json)
    {
        var dto = JsonSerializer.Deserialize<FileDto>(json, new JsonSerializerOptions(JsonSerializerDefaults.Web)
        { RespectNullableAnnotations = true, RespectRequiredConstructorParameters = true })
            ?? throw new JsonException("empty rules file");
        if (dto.Schema != 1) throw new JsonException($"unsupported rules schema {dto.Schema}");
        const RegexOptions options = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
        var timeout = TimeSpan.FromSeconds(2);
        var rules = dto.Rules.Select(r => new Rule(r.Id, r.Name, r.Verdict == "malicious", r.Score, [.. r.Types],
            [.. r.Groups.Select(g => new Group(Math.Max(1, g.Min), [.. g.Any.Select(p => new Regex(p, options, timeout))]))])).ToArray();
        if (rules.Any(r => r.Groups.Length == 0)) throw new JsonException("a rule without conditions would match everything");
        return new RuleSet(dto.Version, dto.Hashes.ToDictionary(h => h.Sha256, h => h.Name, StringComparer.OrdinalIgnoreCase), rules);
    }

    public static RuleSet Bundled()
    {
        using var stream = typeof(RuleSet).Assembly.GetManifestResourceStream("rules.json")!;
        using var copy = new MemoryStream();
        stream.CopyTo(copy);
        return Parse(copy.ToArray());
    }

    public IEnumerable<Match> Test(FileKind kind, string text)
    {
        var type = kind switch { FileKind.Pe => "pe", FileKind.Script => "script", FileKind.Shortcut => "shortcut", FileKind.Elf => "elf", FileKind.Launcher => "launcher", _ => "other" };
        foreach (var rule in rules)
        {
            if (rule.Types.Contains(type) && rule.Groups.All(g => Reaches(g, text)))
                yield return new Match(rule.Id, rule.Name, rule.Malicious, rule.Score);
        }
    }

    private static bool Reaches(Group group, string text)
    {
        var hits = 0;
        foreach (var pattern in group.Any)
        {
            try { if (pattern.IsMatch(text) && ++hits >= group.Min) return true; }
            catch (RegexMatchTimeoutException) { /* treated as no match */ }
        }
        return false;
    }

    /// <summary>
    /// Bytes as searchable text. Dropping the NUL bytes turns UTF-16 strings into plain ones at either
    /// alignment, so one pass covers both encodings.
    /// </summary>
    public static string ToSearchText(ReadOnlySpan<byte> data)
    {
        var chars = new char[data.Length];
        var n = 0;
        foreach (var b in data) if (b != 0) chars[n++] = (char)b;
        return new string(chars, 0, n);
    }
}
