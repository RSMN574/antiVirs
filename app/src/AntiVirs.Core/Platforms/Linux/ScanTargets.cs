using System.IO.Enumeration;
using System.Text;
using System.Text.RegularExpressions;
using AntiVirs.Core.Storage;

namespace AntiVirs.Core.Scanning;

public static partial class ScanTargets
{
    internal static string Home => Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
    private static string Config => Environment.GetEnvironmentVariable("XDG_CONFIG_HOME") is { Length: > 0 } set ? set : Path.Combine(Home, ".config");

    public static string Downloads => UserDirectory("DOWNLOAD") ?? Path.Combine(Home, "Downloads");

    public static IReadOnlyList<string> StartupFolders => [Path.Combine(Config, "autostart"), Path.Combine(Config, "systemd", "user")];

    /// <summary>Folders where new files usually arrive.</summary>
    public static IReadOnlyList<string> UserFolders => [.. new[]
        { Downloads, UserDirectory("DESKTOP") ?? Path.Combine(Home, "Desktop"), Path.Combine(Home, ".local", "bin"), "/tmp", "/var/tmp", "/dev/shm" }
        .Concat(StartupFolders).Where(Directory.Exists).Where(f => f != Home).Distinct(PathRules.Comparer)];

    /// <summary>The user's own names for the standard folders, for example "下載".</summary>
    private static string? UserDirectory(string name)
    {
        try { return UserDirectory(File.ReadLines(Path.Combine(Config, "user-dirs.dirs")), name, Home); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return null; }
    }

    internal static string? UserDirectory(IEnumerable<string> lines, string name, string home)
    {
        var start = $"XDG_{name}_DIR=\"";
        var value = lines.Select(l => l.Trim()).LastOrDefault(l => l.StartsWith(start, StringComparison.Ordinal) && l.EndsWith('"'))?[start.Length..^1];
        if (value is null) return null;
        if (value.StartsWith("$HOME", StringComparison.Ordinal)) value = home + value[5..];
        return value.StartsWith('/') ? Path.TrimEndingDirectorySeparator(value) : null;
    }

    /// <summary>Quick scan: user folders, the shell's start files, autostart programs and what is running now.</summary>
    public static (IReadOnlyList<string> Folders, IReadOnlyList<string> Files) Quick()
    {
        var files = new HashSet<string>(PathRules.Comparer);
        files.UnionWith(RunningPrograms());
        files.UnionWith(Autostart().Select(a => a.Program).OfType<string>());
        foreach (var folder in new[] { Home, Config, Path.Combine(Home, ".local", "share") })
        {
            try { files.UnionWith(Directory.EnumerateFiles(folder)); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        }
        return (UserFolders, [.. files]);
    }

    /// <summary>One tree holds everything here. <see cref="Enter"/> leaves out what is not a local disk.</summary>
    public static IReadOnlyList<string> FixedDrives() => ["/"];

    internal static bool Enter(ref FileSystemEntry folder) =>
        (folder.Attributes & FileAttributes.ReparsePoint) == 0 && !MountTable.NotLocal.Contains(folder.ToFullPath());

    /// <summary>A link is not a file of its own. What it points to is scanned where it is.</summary>
    internal static bool Include(ref FileSystemEntry file) => (file.Attributes & FileAttributes.ReparsePoint) == 0;

    internal static IEnumerable<int> ProcessIds() =>
        Directory.EnumerateDirectories("/proc").Select(d => int.TryParse(Path.GetFileName(d), out var id) ? id : 0).Where(id => id > 0);

    /// <summary>Programs of this user, and the scripts that interpreters are running.</summary>
    public static IEnumerable<string> RunningPrograms()
    {
        foreach (var id in ProcessIds())
        {
            if (ProcessPath(id) is not { } path) continue;
            yield return path;
            if (ScriptOf(id, path) is { } script) yield return script;
        }
    }

    /// <summary>Null for programs of other users, and for programs whose file is gone or lives inside a container.</summary>
    public static string? ProcessPath(int id)
    {
        try
        {
            var path = new FileInfo($"/proc/{id}/exe").LinkTarget;
            return path is not null && Posix.Look(path) is { Kind: Posix.Kind.File } file && Posix.LookThrough($"/proc/{id}/exe") is { } running && file.SameFile(running) ? path : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return null; }
    }

    internal static string? ScriptOf(int id, string program)
    {
        if (!Privacy.DocumentRules.IsScriptHost(program)) return null;
        try
        {
            var words = Encoding.UTF8.GetString(File.ReadAllBytes($"/proc/{id}/cmdline")).Split('\0');
            if (words.Skip(1).FirstOrDefault(w => w.Length > 0 && !w.StartsWith('-')) is not { } first) return null;
            var folder = new DirectoryInfo($"/proc/{id}/cwd").LinkTarget;
            var script = Path.IsPathRooted(first) ? first : folder is null ? null : Path.GetFullPath(Path.Combine(folder, first));
            return script is not null && Posix.Look(script) is { Kind: Posix.Kind.File } ? script : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException) { return null; }
    }

    public static IReadOnlyList<AutostartEntry> Autostart() => Autostart(Home, Config, "/etc", crontab: true);

    internal static IReadOnlyList<AutostartEntry> Autostart(string home, string config, string etc, bool crontab)
    {
        var entries = new List<AutostartEntry>();
        void Add(string place, string name, string command) => entries.Add(new(place, name, Mask(command.Trim())));

        foreach (var folder in new[] { Path.Combine(config, "autostart"), Path.Combine(etc, "xdg", "autostart") })
            foreach (var file in Files(folder, ".desktop"))
                if (Value(Lines(file), "Exec") is { } command) Add("桌面自動啟動", Path.GetFileName(file), command);

        foreach (var folder in new[] { Path.Combine(config, "systemd", "user"), Path.Combine(home, ".local", "share", "systemd", "user"), Path.Combine(etc, "systemd", "user"), Path.Combine(etc, "systemd", "system") })
            foreach (var file in Files(folder, ".service"))
                foreach (var line in Lines(file))
                    if (Unit().Match(line) is { Success: true } unit) Add("systemd 服務", Path.GetFileName(file), unit.Groups[1].Value);

        foreach (var file in Files(Path.Combine(etc, "cron.d"), "").Append(Path.Combine(etc, "crontab")))
            foreach (var line in Lines(file))
                if (CronJob(line, withUser: true) is { } job) Add("排程（cron）", Path.GetFileName(file), job);
        foreach (var folder in new[] { "cron.hourly", "cron.daily", "cron.weekly", "cron.monthly" })
            foreach (var file in Files(Path.Combine(etc, folder), ""))
                if (Path.GetFileName(file) != ".placeholder") Add("排程（cron）", $"{folder}/{Path.GetFileName(file)}", file);
        if (crontab)
            foreach (var line in OwnCrontab())
                if (CronJob(line, withUser: false) is { } job) Add("排程（cron）", "crontab", job);

        // Start files hold much that is harmless. Only lines that fetch, decode, hide or preload something count.
        foreach (var name in ShellFiles)
            foreach (var line in Lines(Path.Combine(home, name)))
                if (!line.TrimStart().StartsWith('#') && Doubtful().IsMatch(line)) Add("終端機啟動檔", name, line);
        foreach (var line in Lines(Path.Combine(etc, "ld.so.preload")))
            if (line.Trim() is { Length: > 0 } library && !library.StartsWith('#')) Add("預先載入的程式庫", "ld.so.preload", library);
        return entries;
    }

    private static readonly string[] ShellFiles =
        [".bashrc", ".bash_profile", ".bash_login", ".profile", ".bash_logout", ".bash_aliases", ".zshrc", ".zprofile", ".zshenv", ".zlogin", ".xprofile", ".xsessionrc", ".pam_environment"];

    private static IEnumerable<string> Files(string folder, string ending)
    {
        try { return [.. Directory.EnumerateFiles(folder).Where(f => f.EndsWith(ending, StringComparison.Ordinal))]; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return []; }
    }

    private static string[] Lines(string file)
    {
        try
        {
            // Follows links, which units and start files often are, but only to ordinary files of a sensible size.
            return Posix.LookThrough(file) is { Kind: Posix.Kind.File, Size: < 1 << 20 } ? File.ReadAllLines(file) : [];
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return []; }
    }

    private static string? Value(IEnumerable<string> lines, string key) =>
        lines.FirstOrDefault(l => l.StartsWith(key + "=", StringComparison.Ordinal))?[(key.Length + 1)..];

    internal static string? CronJob(string line, bool withUser)
    {
        line = line.Trim();
        if (line.Length == 0 || line[0] == '#' || CronSetting().IsMatch(line)) return null;
        var words = line.Split((char[])[' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
        var skip = (line[0] == '@' ? 1 : 5) + (withUser ? 1 : 0);
        return words.Length > skip ? string.Join(' ', words[skip..]) : null;
    }

    private static readonly Lock CronGate = new();
    private static (DateTime Stamp, string[] Lines)? cron;

    /// <summary>Only root may read the file itself, but the folder's time shows when to ask again.</summary>
    private static string[] OwnCrontab()
    {
        var stamp = Directory.GetLastWriteTimeUtc("/var/spool/cron/crontabs");
        lock (CronGate)
        {
            if (cron is { } known && known.Stamp == stamp) return known.Lines;
            var lines = Tool.Run("crontab", ["-l"], TimeSpan.FromSeconds(5)) is { Code: 0 } result ? result.Output.Split('\n') : [];
            cron = (stamp, lines);
            return lines;
        }
    }

    /// <summary>The existing file a command line starts, or null. For "python3 x.py" and "sh -c '/a/b'" that is the script.</summary>
    public static string? ProgramFromCommand(string command)
    {
        var words = Words(command);
        string? host = null;
        for (var i = 0; i < words.Count && i < 12; i++)
        {
            var word = words[i];
            if (word.Length == 0 || word[0] == '-' || Assignment().IsMatch(word) || word is "env" or "exec" or "nohup" or "sudo" or "nice" or "setsid") continue;
            if (Locate(word) is not { } file)
            {
                if (host is null) return null;
                if (word.Contains(' ')) return ProgramFromCommand(word) ?? host;                                    // sh -c "…"
                continue;
            }
            if (host is null && Privacy.DocumentRules.IsScriptHost(file)) { host = file; continue; }
            return host is null || word.Contains('/') ? file : host;
        }
        return host;
    }

    private static string? Locate(string word)
    {
        foreach (var start in new[] { "~/", "$HOME/", "${HOME}/", "%h/" })
            if (word.StartsWith(start, StringComparison.Ordinal)) word = Path.Combine(Home, word[start.Length..]);
        try
        {
            if (word.StartsWith('/')) return File.Exists(word) ? word : null;
            return word.Contains('/') ? null : new[] { "/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/sbin", Path.Combine(Home, ".local", "bin") }
                .Select(f => Path.Combine(f, word)).FirstOrDefault(File.Exists);
        }
        catch (ArgumentException) { return null; }
    }

    private static List<string> Words(string command)
    {
        var words = new List<string>();
        var word = new StringBuilder();
        var quote = '\0';
        var any = false;
        for (var i = 0; i < command.Length; i++)
        {
            var c = command[i];
            if (c == '\\' && quote != '\'' && i + 1 < command.Length) { word.Append(command[++i]); any = true; }
            else if (quote != 0) { if (c == quote) quote = '\0'; else word.Append(c); }
            else if (c is '"' or '\'') { quote = c; any = true; }
            else if (c is ' ' or '\t' or ';' or '&' or '|') { if (any || word.Length > 0) words.Add(word.ToString()); word.Clear(); any = false; }
            else word.Append(c);
        }
        if (any || word.Length > 0) words.Add(word.ToString());
        return words;
    }

    /// <summary>Commands end up in the history and in notifications, so take out what looks like a password or key.</summary>
    internal static string Mask(string command) => Secret().Replace(command, "$1***");

    [GeneratedRegex(@"((?:pass(?:word|wd)?|token|secret|api[_-]?key|auth[_-]?key|access[_-]?key|authorization|bearer|credential)\w*[""']?\s*[=:\s]\s*[""']?(?:bearer\s+|basic\s+)?|://[^/\s:@]+:)[^\s""'@;|&]+", RegexOptions.IgnoreCase)]
    private static partial Regex Secret();

    [GeneratedRegex(@"^\s*Exec(?:Start|StartPre|StartPost)\s*=\s*[-@:+!]*(\S.*)$")]
    private static partial Regex Unit();

    [GeneratedRegex(@"^\w+\s*=")]
    private static partial Regex CronSetting();

    [GeneratedRegex(@"^\w+=")]
    private static partial Regex Assignment();

    [GeneratedRegex(@"\b(curl|wget|nc|ncat|netcat|socat)\s|/dev/(tcp|udp|shm)/|\bbase64\b|(^|[\s'""=(])/(var/)?tmp/|\bnohup\b|\bsetsid\b|LD_PRELOAD|LD_AUDIT|\bPROMPT_COMMAND\s*=.*(\$\(|`|;)|alias\s+(sudo|su|ssh|passwd)\s*=|&\s*$")]
    private static partial Regex Doubtful();
}
