namespace AntiVirs.Core.Scanning;

/// <summary>
/// Turns facts about a file into signals. A file is suspicious only with a total of 50 or more from two
/// different groups, at least one of them strong. Unsigned files in Temp are normal and must not trip this.
/// </summary>
public static partial class Heuristics
{
    public const int Threshold = 50;
    public const int StrongSignal = 25;

    public static List<Signal> Inspect(string path, FileKind kind, SignatureInfo signature, PeFacts pe, ReadOnlySpan<byte> content, bool fromInternet)
    {
        var signals = new List<Signal>();
        var name = Path.GetFileName(path);
        var stem = Path.GetFileNameWithoutExtension(name);

        if (kind != FileKind.Shortcut && DisguiseScore(name, stem) is > 0 and var disguise)
            signals.Add(new("disguise", disguise, $"雙重副檔名，偽裝成文件或圖片：{name}"));
        if (name.AsSpan().IndexOfAny('\u202E', '\u202D', '\u2066') >= 0)
            signals.Add(new("disguise", 50, "檔名含有反轉文字方向的隱藏字元"));

        Native(signals, path, kind, signature, pe, content, fromInternet);
        return signals;
    }

    private static int DisguiseScore(string name, string stem)
    {
        var inner = Path.GetExtension(stem.TrimEnd()).ToLowerInvariant();
        if (!FileKinds.RunsOnDoubleClick(name) || !FileKinds.DisguiseExtensions.Contains(inner)) return 0;
        // "index.html.js" is ordinary build output and "make list.txt.bat" a script that writes a text file.
        var plainText = inner is ".html" or ".htm" or ".json" or ".xml" or ".txt" or ".csv";
        if (!plainText || Path.GetExtension(name).ToLowerInvariant() is ".exe" or ".scr" or ".com" or ".pif") return 40;
        return name.EndsWith(".js", StringComparison.OrdinalIgnoreCase) ? 0 : 20;
    }

    public static bool IsSuspicious(IReadOnlyCollection<Signal> signals) =>
        signals.Sum(s => s.Score) >= Threshold
        && signals.Select(s => s.Group).Distinct().Count() >= 2
        && signals.Any(s => s.Score >= StrongSignal);

    /// <summary>What to look for on this system: names, places and signatures.</summary>
    static partial void Native(List<Signal> signals, string path, FileKind kind, SignatureInfo signature, PeFacts pe, ReadOnlySpan<byte> content, bool fromInternet);
}
