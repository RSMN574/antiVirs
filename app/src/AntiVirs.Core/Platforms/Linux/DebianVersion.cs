namespace AntiVirs.Core.Vulnerabilities;

/// <summary>The order of Debian package versions, as dpkg defines it: [epoch:]upstream[-revision].</summary>
public static class DebianVersion
{
    public static int Compare(string a, string b)
    {
        var (x, y) = (Split(a), Split(b));
        var order = x.Epoch.CompareTo(y.Epoch);
        if (order == 0) order = Part(x.Upstream, y.Upstream);
        return order != 0 ? order : Part(x.Revision, y.Revision);
    }

    private static (long Epoch, string Upstream, string Revision) Split(string version)
    {
        version = version.Trim();
        long epoch = 0;
        if (version.IndexOf(':') is > 0 and var colon && long.TryParse(version.AsSpan(0, colon), out epoch)) version = version[(colon + 1)..];
        var dash = version.LastIndexOf('-');
        return dash < 0 ? (epoch, version, "") : (epoch, version[..dash], version[(dash + 1)..]);
    }

    /// <summary>Text and numbers in turn. "~" sorts before everything, even before the end; letters before other signs.</summary>
    private static int Part(string a, string b)
    {
        int i = 0, j = 0;
        while (i < a.Length || j < b.Length)
        {
            while (i < a.Length && !char.IsAsciiDigit(a[i]) || j < b.Length && !char.IsAsciiDigit(b[j]))
            {
                var order = Weight(a, i) - Weight(b, j);
                if (order != 0) return order;
                i++;
                j++;
            }
            while (i < a.Length && a[i] == '0') i++;
            while (j < b.Length && b[j] == '0') j++;
            var first = 0;
            while (i < a.Length && j < b.Length && char.IsAsciiDigit(a[i]) && char.IsAsciiDigit(b[j]))
            {
                if (first == 0) first = a[i] - b[j];
                i++;
                j++;
            }
            if (i < a.Length && char.IsAsciiDigit(a[i])) return 1;          // more digits: the larger number
            if (j < b.Length && char.IsAsciiDigit(b[j])) return -1;
            if (first != 0) return first;
        }
        return 0;
    }

    private static int Weight(string text, int at) =>
        at >= text.Length || char.IsAsciiDigit(text[at]) ? 0 : text[at] == '~' ? -1 : char.IsAsciiLetter(text[at]) ? text[at] : text[at] + 256;
}
