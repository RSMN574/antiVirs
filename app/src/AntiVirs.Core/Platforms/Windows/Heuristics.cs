using AntiVirs.Core.Storage;

namespace AntiVirs.Core.Scanning;

public static partial class Heuristics
{
    private static readonly HashSet<string> SystemNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "svchost", "lsass", "csrss", "winlogon", "services", "smss", "wininit", "explorer", "dwm", "taskhostw", "runtimebroker",
        "conhost", "spoolsv", "msmpeng", "securityhealthservice", "ctfmon", "dllhost", "rundll32", "sihost", "fontdrvhost",
        "svhost", "scvhost", "svchosts", "svch0st", "lsasss", "expl0rer", "winlogin",
    };

    static partial void Native(List<Signal> signals, string path, FileKind kind, SignatureInfo signature, PeFacts pe, ReadOnlySpan<byte> content, bool fromInternet)
    {
        var name = Path.GetFileName(path);
        var stem = Path.GetFileNameWithoutExtension(name);
        if (kind == FileKind.Pe)
        {
            if (FileKinds.IsDisguisedPe(name))
                signals.Add(new("disguise", 45, $"內容是執行檔，副檔名卻是 {Path.GetExtension(name)}"));
            if (SystemNames.Contains(stem) && !PathRules.IsSystemPath(path) && !signature.IsMicrosoft)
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
    }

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
