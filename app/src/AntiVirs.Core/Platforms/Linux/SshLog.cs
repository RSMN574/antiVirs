using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using AntiVirs.Core.Storage;

namespace AntiVirs.Core.Remote;

/// <summary>
/// What the SSH server of this computer logged. The journal comes first, then auth.log for the time before it. An ordinary user
/// may often read neither; then the list of terminal logins (wtmp) shows at least who got in.
/// </summary>
public static partial class SshLog
{
    private const string Remedy = "需要系統管理員權限。請改用 sudo 執行，或把使用者加入 adm 群組後重新登入";

    public static SshLogs Read(DateTimeOffset since)
    {
        var events = new List<SshEvent>();
        List<string> sources = [], unread = [];
        var covered = DateTimeOffset.Now;

        if (Journal() is { } readable)
        {
            if (!readable) unread.Add("系統日誌（journal）：" + Remedy);
            else if (ReadJournal(since, events) && FirstInJournal() is { } first)
            {
                sources.Add("系統日誌（journal）");
                covered = first;
            }
            else unread.Add("系統日誌（journal）：讀取失敗");
        }

        if (covered > since)
        {
            var files = AuthLogs();
            var older = new List<SshEvent>();
            foreach (var file in files)
            {
                try
                {
                    if (File.GetLastWriteTimeUtc(file) < since.UtcDateTime) continue;
                    using var reader = Open(file);
                    DateTimeOffset? start = null;
                    while (reader.ReadLine() is { } line)
                    {
                        if (Split(line, DateTimeOffset.Now) is not { } entry) continue;
                        start ??= entry.Time;
                        if (entry.Message is { } message && entry.Time >= since && entry.Time < covered && SshLogins.Parse(entry.Time, message) is { } e) older.Add(e);
                    }
                    sources.Add(file);
                    if (start is { } s && s < covered) covered = s;
                }
                catch (UnauthorizedAccessException) { unread.Add($"{file}：{Remedy}"); }
                catch (Exception e) when (e is IOException or InvalidDataException) { unread.Add($"{file}：{e.Message}"); }
            }
            events.AddRange(older);
        }

        string? note = null;
        if (sources.Count == 0 && ReadTerminalLogins("/var/log/wtmp", since) is { } logins)
        {
            events.AddRange(logins);
            sources.Add("終端機登入紀錄（wtmp）");
            note = "只讀得到終端機登入紀錄：看不到失敗的嘗試，也看不到 scp、sftp 或直接執行指令的連線。";
            covered = since;
        }
        var server = File.Exists("/usr/sbin/sshd");
        return new(events, Sessions("/run/systemd/sessions"), sources, unread, server, covered < since ? since : covered, note);
    }

    /// <summary>The address this command is used from, or null when it was not started over SSH.</summary>
    public static string? CurrentClient()
    {
        if (Environment.GetEnvironmentVariable("SSH_CLIENT") is { Length: > 0 } own) return own.Split(' ')[0];
        // sudo removes the variable. The shell it was started from still has it.
        try
        {
            for (int id = Environment.ProcessId, steps = 0; id > 1 && steps < 32; steps++)
            {
                foreach (var entry in File.ReadAllText($"/proc/{id}/environ").Split('\0'))
                    if (entry.StartsWith("SSH_CLIENT=", StringComparison.Ordinal)) return entry[11..].Split(' ')[0];
                var stat = File.ReadAllText($"/proc/{id}/stat");
                id = int.Parse(stat[(stat.LastIndexOf(')') + 2)..].Split(' ')[1], CultureInfo.InvariantCulture);
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or FormatException) { }
        return null;
    }

    /// <summary>Null when there is none. Without the right to read it, journalctl prints nothing and still reports success.</summary>
    private static bool? Journal()
    {
        if (Tool.Find("journalctl") is null) return null;
        string id;
        try { id = File.ReadAllText("/etc/machine-id").Trim(); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return null; }
        var found = false;
        foreach (var root in new[] { "/var/log/journal", "/run/log/journal" })
        {
            var file = Path.Combine(root, id, "system.journal");
            try
            {
                using var _ = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                return true;
            }
            catch (UnauthorizedAccessException) { found = true; }
            catch (IOException) { found |= Directory.Exists(Path.Combine(root, id)); }
        }
        return found ? false : null;
    }

    private static bool ReadJournal(DateTimeOffset since, List<SshEvent> events)
    {
        // _UID is filled in by the system, so another user cannot slip in a line that looks like the server's.
        string[] arguments = ["--no-pager", "--quiet", "--output=json", "--output-fields=MESSAGE", $"--since=@{since.ToUnixTimeSeconds()}",
            "_UID=0", "SYSLOG_IDENTIFIER=sshd", "SYSLOG_IDENTIFIER=sshd-session", "SYSLOG_IDENTIFIER=sshd-auth"];
        if (Lines("journalctl", arguments, line => { if (FromJournal(line) is { } e) events.Add(e); return true; }) != 0) return false;
        return true;
    }

    private static DateTimeOffset? FirstInJournal()
    {
        DateTimeOffset? first = null;
        Lines("journalctl", ["--no-pager", "--quiet", "--output=json", "--output-fields=PRIORITY"], line => { first = JournalTime(line); return first is null; });
        return first;
    }

    private static DateTimeOffset? JournalTime(string line)
    {
        try
        {
            using var entry = JsonDocument.Parse(line);
            return entry.RootElement.TryGetProperty("__REALTIME_TIMESTAMP", out var t) && long.TryParse(t.GetString(), out var micro) ? DateTimeOffset.FromUnixTimeMilliseconds(micro / 1000).ToLocalTime() : null;
        }
        catch (JsonException) { return null; }
    }

    internal static SshEvent? FromJournal(string line)
    {
        try
        {
            using var entry = JsonDocument.Parse(line);
            if (JournalTime(line) is not { } time || !entry.RootElement.TryGetProperty("MESSAGE", out var message)) return null;
            // A message with unusual bytes is given as a list of numbers.
            var text = message.ValueKind == JsonValueKind.String ? message.GetString()!
                : message.ValueKind == JsonValueKind.Array ? Encoding.UTF8.GetString([.. message.EnumerateArray().Select(n => n.GetByte())]) : "";
            return SshLogins.Parse(time, text);
        }
        catch (Exception e) when (e is JsonException or FormatException) { return null; }
    }

    /// <summary>Reads line by line until the program ends or <paramref name="next"/> says stop. Returns the exit code, 0 when stopped.</summary>
    private static int Lines(string name, string[] arguments, Func<string, bool> next)
    {
        if (Tool.Find(name) is not { } program) return -1;
        try
        {
            using var process = Process.Start(Tool.Command(program, arguments))!;
            process.ErrorDataReceived += (_, _) => { };
            process.BeginErrorReadLine();
            while (process.StandardOutput.ReadLine() is { } line)
                if (!next(line)) { process.Kill(); return 0; }
            process.WaitForExit();
            return process.ExitCode;
        }
        catch (Exception e) when (e is System.ComponentModel.Win32Exception or InvalidOperationException) { return -1; }
    }

    private static IReadOnlyList<string> AuthLogs()
    {
        try { return [.. Directory.EnumerateFiles("/var/log", "auth.log*").Order(StringComparer.Ordinal)]; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return []; }
    }

    private static StreamReader Open(string file)
    {
        var stream = File.OpenRead(file);
        return new(file.EndsWith(".gz", StringComparison.Ordinal) ? new GZipStream(stream, CompressionMode.Decompress) : stream);
    }

    /// <summary>The date and, for lines of the SSH server, the message.</summary>
    internal static (DateTimeOffset Time, string? Message)? Split(string line, DateTimeOffset now)
    {
        if (Syslog().Match(line) is not { Success: true } match) return null;
        var date = match.Groups[1].Value;
        DateTimeOffset time;
        if (char.IsAsciiDigit(date[0]))
        {
            if (!DateTimeOffset.TryParse(date, CultureInfo.InvariantCulture, out time)) return null;
        }
        else
        {
            // The old format has no year. 29 February only parses with a year that has one.
            if (!DateTime.TryParseExact($"{now.Year} {Spaces().Replace(date, " ")}", "yyyy MMM d HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out var local)
                && !DateTime.TryParseExact($"{now.Year - 1} {Spaces().Replace(date, " ")}", "yyyy MMM d HH:mm:ss", CultureInfo.InvariantCulture, DateTimeStyles.None, out local)) return null;
            time = new(local);
            if (time > now.AddDays(1)) time = new(local.AddYears(-1));
        }
        return (time, match.Groups[2].Value is "sshd" or "sshd-session" or "sshd-auth" ? match.Groups[3].Value : null);
    }

    /// <summary>Logins recorded by the system for "last". Null when the file is missing or unreadable.</summary>
    internal static IReadOnlyList<SshEvent>? ReadTerminalLogins(string file, DateTimeOffset since, Architecture? architecture = null)
    {
        // struct utmp. 64-bit PCs kept the 32-bit form, ARM has wider times.
        var (size, timeAt, addressAt) = (architecture ?? RuntimeInformation.OSArchitecture) == Architecture.X64 ? (384, 340, 348) : (400, 344, 360);
        try
        {
            using var stream = File.OpenRead(file);
            var events = new List<SshEvent>();
            var record = new byte[size];
            while (stream.ReadAtLeast(record, size, throwOnEndOfStream: false) == size)
            {
                if (BinaryPrimitives.ReadInt32LittleEndian(record) != 7) continue;                                  // USER_PROCESS
                var line = Text(record.AsSpan(8, 32));
                var time = DateTimeOffset.FromUnixTimeSeconds(BinaryPrimitives.ReadUInt32LittleEndian(record.AsSpan(timeAt))).ToLocalTime();
                var raw = record.AsSpan(addressAt, 16);
                if (time < since || !line.StartsWith("pts/", StringComparison.Ordinal) || raw.IndexOfAnyExcept((byte)0) < 0) continue;
                var address = raw[4..].IndexOfAnyExcept((byte)0) < 0 ? new IPAddress(raw[..4]) : new IPAddress(raw);
                events.Add(new(time, SshOutcome.Success, Text(record.AsSpan(44, 32)), SshLogins.Normal(address.ToString()), ""));
            }
            return events;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return null; }
    }

    private static string Text(ReadOnlySpan<byte> field) => Encoding.UTF8.GetString(field.IndexOf((byte)0) is >= 0 and var end ? field[..end] : field);

    /// <summary>Open sessions as systemd-logind keeps them. Every user may read these.</summary>
    internal static IReadOnlyList<SshSession> Sessions(string folder)
    {
        var sessions = new List<SshSession>();
        try
        {
            foreach (var file in Directory.EnumerateFiles(folder))
            {
                if (file.EndsWith(".ref", StringComparison.Ordinal)) continue;
                var values = File.ReadLines(file).Select(l => l.Split('=', 2)).Where(p => p.Length == 2).ToLookup(p => p[0], p => p[1]);
                string Get(string key) => values[key].FirstOrDefault() ?? "";
                if (Get("REMOTE") != "1" || Get("SERVICE") != "sshd" || Get("STATE") == "closing" || Get("REMOTE_HOST").Length == 0) continue;
                sessions.Add(new(Get("USER"), SshLogins.Normal(Get("REMOTE_HOST")), long.TryParse(Get("REALTIME"), out var micro) ? DateTimeOffset.FromUnixTimeMilliseconds(micro / 1000).ToLocalTime() : null));
            }
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        return sessions;
    }

    [GeneratedRegex(@"^(\d{4}-\S+|[A-Z][a-z]{2}\s+\d+ \d\d:\d\d:\d\d) \S+ ([^\s\[:]+)(?:\[\d+\])?: (.*)$")]
    private static partial Regex Syslog();

    [GeneratedRegex(@"\s+")]
    private static partial Regex Spaces();
}
