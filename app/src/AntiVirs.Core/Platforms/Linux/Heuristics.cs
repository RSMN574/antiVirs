using System.Text;
using System.Text.RegularExpressions;
using AntiVirs.Core.Storage;

namespace AntiVirs.Core.Scanning;

public static partial class Heuristics
{
    static partial void Native(List<Signal> signals, string path, FileKind kind, SignatureInfo signature, PeFacts pe, ReadOnlySpan<byte> content, bool fromInternet)
    {
        var name = Path.GetFileName(path);
        if (kind == FileKind.Pe && FileKinds.IsDisguisedPe(name))
        {
            signals.Add(new("disguise", 45, $"內容是執行檔，副檔名卻是 {Path.GetExtension(name)}"));
            signals.Add(new("foreign", 10, "這是 Windows 程式"));
        }
        if (kind == FileKind.Elf)
        {
            if (FileKinds.DisguiseExtensions.Contains(Path.GetExtension(name)))
                signals.Add(new("disguise", 45, $"內容是程式，副檔名卻是 {Path.GetExtension(name)}"));
            if (KernelNames().IsMatch(name) || DaemonNames.Contains(name) && !signature.IsTrusted && IsTemporary(path))
                signals.Add(new("masquerade", 45, $"使用系統程式的名稱 {name}，但不是系統安裝的"));
            if (ElfAnalysis.Obscured(content) is { } obscured) signals.Add(new("packed", obscured.Score, obscured.Reason));
        }
        if (kind == FileKind.Launcher) InspectLauncher(signals, name, content);

        if (kind is not (FileKind.Elf or FileKind.Script or FileKind.Launcher)) return;
        if (signature.State == SignatureState.Invalid) signals.Add(new("signature", 30, $"內容和套件 {signature.Signer} 安裝時不同"));
        else if (!signature.IsTrusted) signals.Add(new("signature", 10, "不屬於任何已安裝的套件"));
        if (IsTemporary(path)) signals.Add(new("location", 10, "放在一般程式不會使用的位置"));
        if (fromInternet) signals.Add(new("origin", 10, "從網際網路下載"));
    }

    /// <summary>A launcher can carry any name and icon, so it can look like a document and run a command.</summary>
    private static void InspectLauncher(List<Signal> signals, string name, ReadOnlySpan<byte> content)
    {
        string command = "", title = "", icon = "";
        foreach (var line in Encoding.UTF8.GetString(content[..Math.Min(content.Length, 64 << 10)]).Split('\n'))
        {
            var cut = line.IndexOf('=');
            if (cut <= 0) continue;
            var (key, value) = (line[..cut].Trim(), line[(cut + 1)..].Trim());
            if (key == "Exec" && command.Length == 0) command = value;
            else if (key == "Name" && title.Length == 0) title = value;
            else if (key == "Icon" && icon.Length == 0) icon = value;
        }
        var shown = new[] { title, Path.GetFileNameWithoutExtension(name) }.FirstOrDefault(t => FileKinds.DisguiseExtensions.Contains(Path.GetExtension(t.TrimEnd())));
        if (shown is not null) signals.Add(new("disguise", 40, $"啟動項目偽裝成文件：{shown}"));
        else if (DocumentIcon().IsMatch(icon) && ShellCommand().IsMatch(command)) signals.Add(new("disguise", 30, "啟動項目使用文件的圖示，實際上會執行指令"));
        if (ShellCommand().IsMatch(command)) signals.Add(new("command", 20, "會透過命令列直譯器執行指令"));
    }

    private static bool IsTemporary(string path) => new[] { "/tmp", "/var/tmp", "/dev/shm", Path.GetTempPath() }.Any(f => PathRules.IsUnder(path, f));

    private static readonly HashSet<string> DaemonNames = new(StringComparer.Ordinal)
        { "systemd", "sshd", "crond", "cron", "dbus-daemon", "init", "udevd", "rsyslogd", "bash", "sh", "sudo", "su", "login", "agetty", "networkd", "journald" };

    /// <summary>Threads of the kernel. They never have a file.</summary>
    [GeneratedRegex(@"^\[.+\]$|^(kworker|kthreadd|ksoftirqd|kswapd|khugepaged|kdevtmpfsi|kinsing|migration|rcu_\w+|watchdogd)([/\d:].*)?$")]
    private static partial Regex KernelNames();

    [GeneratedRegex(@"pdf|x-office|document|spreadsheet|presentation|text-x|image-x|image-jpeg|word|excel", RegexOptions.IgnoreCase)]
    private static partial Regex DocumentIcon();

    [GeneratedRegex(@"(^|[\s/""'])(ba|da|z|k)?sh[""']?\s+-\w*c\b|(^|[\s/""'])(python[\d.]*|perl|ruby|node|php)[""']?\s+-[cer]\b", RegexOptions.IgnoreCase)]
    private static partial Regex ShellCommand();
}
