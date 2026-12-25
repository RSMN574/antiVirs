using AntiVirs.Core.Storage;

namespace AntiVirs.Core.Scanning;

/// <summary>
/// Turns facts about a file into signals. A file is suspicious only with a total of 50 or more from two
/// different groups, at least one of them strong. Unsigned files in Temp are normal and must not trip this.
/// </summary>
public static class Heuristics
{
    public const int Threshold = 50;
    public const int StrongSignal = 25;

    private static readonly HashSet<string> SystemNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "svchost", "lsass", "csrss", "winlogon", "services", "smss", "wininit", "explorer", "dwm", "taskhostw", "runtimebroker",
        "conhost", "spoolsv", "msmpeng", "securityhealthservice", "ctfmon", "dllhost", "rundll32", "sihost", "fontdrvhost",
        "svhost", "scvhost", "svchosts", "svch0st", "lsasss", "expl0rer", "winlogin",
    };

    public static List<Signal> Inspect(string path, FileKind kind, SignatureInfo signature, PeFacts pe, bool fromInternet)
    {
        var signals = new List<Signal>();
        var name = Path.GetFileName(path);
        var stem = Path.GetFileNameWithoutExtension(name);

        if (kind != FileKind.Shortcut && DisguiseScore(name, stem) is > 0 and var disguise)
            signals.Add(new("disguise", disguise, $"雙重副檔名，偽裝成文件或圖片：{name}"));
        if (name.AsSpan().IndexOfAny('\u202E', '\u202D', '\u2066') >= 0)
            signals.Add(new("disguise", 50, "檔名含有反轉文字方向的隱藏字元"));

        if (kind == FileKind.Pe)
        {
            if (FileKinds.IsDisguisedPe(name))
                signals.Add(new("disguise", 45, $"內容是執行檔，副檔名卻是 {Path.GetExtension(name)}"));
            if (SystemNames.Contains(stem) && !PathRules.IsWindowsPath(path) && !signature.IsMicrosoft)
                signals.Add(new("masquerade", 45, $"使用系統程式的名稱 {name}，但不在 Windows 資料夾內"));
            if (signature.State == SignatureState.Invalid)
                signals.Add(new("signature", 30, "數位簽章無效：檔案在簽署後被改過"));
            else if (signature.State == SignatureState.Unsigned)
                signals.Add(new("signature", 10, "沒有數位簽章"));
            if (pe.Packed) signals.Add(new("packed", 15, pe.PackReason));
        }

        if (kind is (FileKind.Pe or FileKind.Script) && IsStartupFolder(path))
            signals.Add(new("location", 20, "放在開機啟動資料夾"));
        else if (kind is (FileKind.Pe or FileKind.Script) && IsUnusualLocation(path))
            signals.Add(new("location", 10, "放在一般程式不會使用的位置"));
        if (fromInternet && kind is (FileKind.Pe or FileKind.Script or FileKind.Shortcut))
            signals.Add(new("origin", 10, "從網際網路下載"));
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

    private static bool IsStartupFolder(string path) =>
        PathRules.IsUnder(path, Environment.GetFolderPath(Environment.SpecialFolder.Startup))
        || PathRules.IsUnder(path, Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup));

    private static bool IsUnusualLocation(string path)
    {
        var folder = Path.GetDirectoryName(path) ?? "";
        return PathRules.IsUnder(path, Path.GetTempPath())
            || folder.Equals(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), StringComparison.OrdinalIgnoreCase)
            || folder.Equals(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), StringComparison.OrdinalIgnoreCase)
            || folder.Equals(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), StringComparison.OrdinalIgnoreCase)
            || PathRules.IsUnder(path, Environment.GetEnvironmentVariable("PUBLIC") ?? "");
    }
}
