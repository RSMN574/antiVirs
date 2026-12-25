using System.Text.RegularExpressions;

namespace AntiVirs.Core.Vulnerabilities;

/// <summary>Compares the version strings found in the wild. Never throws.</summary>
public static partial class VersionOrder
{
    private static readonly HashSet<string> PreRelease = ["alpha", "beta", "rc", "pre", "preview", "dev", "canary", "nightly", "insider"];

    public static bool IsUsable(string? version) => version is not null && Normalise(version) is { Length: > 0 } text && char.IsAsciiDigit(text[0]);

    public static int Compare(string left, string right)
    {
        var a = Tokens().Matches(Normalise(left));
        var b = Tokens().Matches(Normalise(right));
        for (var i = 0; i < Math.Max(a.Count, b.Count); i++)
        {
            var order = i >= a.Count ? -Trailing(b[i].Value) : i >= b.Count ? Trailing(a[i].Value) : Token(a[i].Value, b[i].Value);
            if (order != 0) return order;
        }
        return 0;
    }

    /// <summary>What an extra part means: ".0" nothing, "beta" earlier, anything else later.</summary>
    private static int Trailing(string token) => char.IsAsciiDigit(token[0]) ? (token.All(c => c == '0') ? 0 : 1) : PreRelease.Contains(token) ? -1 : 1;

    private static int Token(string a, string b)
    {
        bool x = char.IsAsciiDigit(a[0]), y = char.IsAsciiDigit(b[0]);
        if (x != y) return x ? 1 : -1;
        if (!x) return PreRelease.Contains(a) == PreRelease.Contains(b) ? Math.Sign(string.CompareOrdinal(a, b)) : PreRelease.Contains(a) ? -1 : 1;
        a = a.TrimStart('0');
        b = b.TrimStart('0');
        return a.Length != b.Length ? Math.Sign(a.Length - b.Length) : Math.Sign(string.CompareOrdinal(a, b));
    }

    private static string Normalise(string version)
    {
        var text = version.Trim().ToLowerInvariant().Replace(',', '.');
        text = Noise().Replace(text, "");
        return text.TrimStart('v').Trim();
    }

    /// <summary>Ranges as the feed writes them: "&gt;=1.2,&lt;2.0".</summary>
    public static bool InRange(string version, string range)
    {
        foreach (var part in range.Split(','))
        {
            if (part.Length < 2) return false;
            var width = part[1] == '=' ? 2 : 1;
            var bound = part[width..];
            // A product that moved between "7.1" and "2024.1" numbering cannot be compared across the change.
            if (!IsUsable(bound) || IsYear(version) != IsYear(bound)) return false;
            var order = Compare(version, bound);
            var ok = part[..width] switch { "<" => order < 0, "<=" => order <= 0, ">" => order > 0, ">=" => order >= 0, "=" => order == 0, _ => false };
            if (!ok) return false;
        }
        return true;
    }

    private static bool IsYear(string version) =>
        Tokens().Match(Normalise(version)) is { Success: true } first && first.Value.Length == 4 && first.Value[..2] is ("19" or "20");

    [GeneratedRegex(@"\d+|[a-z]+")]
    private static partial Regex Tokens();

    /// <summary>Build numbers in brackets, and OpenVPN's installer suffix.</summary>
    [GeneratedRegex(@"\s*\(.*$|-i\d+.*$")]
    private static partial Regex Noise();
}
