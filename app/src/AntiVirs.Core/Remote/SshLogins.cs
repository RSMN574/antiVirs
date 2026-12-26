using System.Net;
using System.Text.RegularExpressions;
using AntiVirs.Core.Storage;

namespace AntiVirs.Core.Remote;

/// <param name="Method">How the user proved who they are, for example "publickey". Empty when the source does not say.</param>
public sealed record SshEvent(DateTimeOffset Time, SshOutcome Outcome, string User, string Address, string Method);

/// <summary>Dropped: the other side gave up before it was let in. Servers that only take keys log this instead of a failure.</summary>
public enum SshOutcome { Success, Failure, Dropped }

/// <summary>A connection that is open right now.</summary>
public sealed record SshSession(string User, string Address, DateTimeOffset? Since);

/// <param name="Unread">What could not be read, and why. While this is not empty, "no logins" cannot be claimed.</param>
/// <param name="From">The start of the period the sources really cover.</param>
public sealed record SshLogs(IReadOnlyList<SshEvent> Events, IReadOnlyList<SshSession> Sessions, IReadOnlyList<string> Sources, IReadOnlyList<string> Unread,
    bool ServerInstalled, DateTimeOffset From, string? Note = null)
{
    public bool Complete => Sources.Count > 0 && Unread.Count == 0;
}

public sealed record SshAddress(string Address, bool Known, bool Current, bool Active, IReadOnlyList<string> Users, IReadOnlyList<string> Methods,
    int Logins, int Failures, DateTimeOffset? First, DateTimeOffset? Last, bool Guessed)
{
    public bool IsLocal => SshLogins.IsLoopback(Address);
    public bool IsPrivate => SshLogins.IsPrivate(Address);
    /// <summary>Somebody got in from an address the user has not confirmed.</summary>
    public bool Unknown => !Known && !IsLocal && (Logins > 0 || Active);
}

/// <param name="Attackers">Addresses that only failed, most attempts first.</param>
public sealed record SshReport(IReadOnlyList<SshAddress> LoggedIn, IReadOnlyList<SshAddress> Attackers)
{
    public bool HasUnknown => LoggedIn.Any(a => a.Unknown);
}

/// <summary>Turns what the SSH server logged into a list of addresses.</summary>
public static partial class SshLogins
{
    /// <summary>This many failures shortly before a login look like guessing.</summary>
    internal const int Guesses = 5;

    /// <summary>
    /// One message of the server, without the date in front. The other side chooses the user name, so it may be made to look
    /// like the end of a message. The real address is always the last one.
    /// </summary>
    public static SshEvent? Parse(DateTimeOffset time, string message)
    {
        if (message.StartsWith("sshd: ", StringComparison.Ordinal)) message = message[6..];         // Windows
        message = message.Trim();
        if (Accepted().Match(message) is { Success: true } a) return new(time, SshOutcome.Success, a.Groups[2].Value, Normal(a.Groups[3].Value), a.Groups[1].Value);
        if (Failed().Match(message) is { Success: true } f && f.Groups[1].Value != "none") return new(time, SshOutcome.Failure, f.Groups[2].Value, Normal(f.Groups[3].Value), f.Groups[1].Value);
        if (Gone().Match(message) is { Success: true } g) return new(time, SshOutcome.Dropped, g.Groups[1].Value, Normal(g.Groups[2].Value), "");
        return null;
    }

    public static SshReport Analyse(IEnumerable<SshEvent> events, IEnumerable<SshSession> sessions, IReadOnlyCollection<string> known, string? current = null)
    {
        var active = sessions.ToLookup(s => Normal(s.Address));
        var byAddress = events.ToLookup(e => e.Address);
        current = current is null ? null : Normal(current);
        var all = byAddress.Select(g => g.Key).Union(active.Select(g => g.Key)).Select(address =>
        {
            var list = byAddress[address].OrderBy(e => e.Time).ToList();
            var logins = list.Where(e => e.Outcome == SshOutcome.Success).ToList();
            // Both kinds are written for the same attempt on some servers, so take the larger number instead of the sum.
            int Tries(IEnumerable<SshEvent> some) => some.GroupBy(e => e.Outcome).Where(k => k.Key != SshOutcome.Success).Select(k => k.Count()).DefaultIfEmpty(0).Max();
            var guessed = logins.Any(l => l.Method != "publickey" && Tries(list.Where(e => e.Time <= l.Time && e.Time > l.Time.AddDays(-1))) >= Guesses);
            var users = (logins.Count > 0 || active.Contains(address) ? logins.Select(l => l.User).Concat(active[address].Select(s => s.User)) : list.Select(l => l.User));
            var times = logins.Count > 0 ? logins : list;
            return new SshAddress(address, IsKnown(address, known), address == current, active.Contains(address), [.. users.Where(u => u.Length > 0).Distinct()],
                [.. logins.Select(l => l.Method).Where(m => m.Length > 0).Distinct()], logins.Count, Tries(list),
                times.FirstOrDefault()?.Time ?? active[address].Min(s => s.Since), times.LastOrDefault()?.Time ?? active[address].Max(s => s.Since), guessed);
        }).ToList();
        return new([.. all.Where(a => a.Logins > 0 || a.Active).OrderByDescending(a => a.Unknown).ThenByDescending(a => a.Guessed).ThenByDescending(a => a.Last)],
            [.. all.Where(a => a.Logins == 0 && !a.Active).OrderByDescending(a => a.Failures)]);
    }

    /// <summary>One spelling for each address. "::ffff:1.2.3.4" is the same computer as "1.2.3.4".</summary>
    internal static string Normal(string address)
    {
        address = address.Trim('[', ']');
        return IPAddress.TryParse(address, out var ip) ? (ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip).ToString() : address;
    }

    internal static bool IsLoopback(string address) => IPAddress.TryParse(address, out var ip) && IPAddress.IsLoopback(ip);

    private static readonly IPNetwork[] Private = [.. new[] { "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "fc00::/7", "fe80::/10" }.Select(IPNetwork.Parse)];
    internal static bool IsPrivate(string address) => IPAddress.TryParse(address, out var ip) && Private.Any(n => n.BaseAddress.AddressFamily == ip.AddressFamily && n.Contains(ip));

    private static bool IsKnown(string address, IReadOnlyCollection<string> known) => IPAddress.TryParse(address, out var ip)
        && known.Any(k => IPNetwork.TryParse(k.Contains('/') ? k : $"{k}/{(k.Contains(':') ? 128 : 32)}", out var n) && n.BaseAddress.AddressFamily == ip.AddressFamily && n.Contains(ip));

    /// <summary>An address, or a network such as 192.168.1.0/24, in its usual spelling. Null when it is neither, or so wide that it would hide strangers.</summary>
    public static string? Entry(string text)
    {
        var parts = text.Trim().Split('/');
        if (parts.Length > 2 || !IPAddress.TryParse(parts[0], out var ip) || ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork && parts[0].Count(c => c == '.') != 3) return null;
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();
        ip = new IPAddress(ip.GetAddressBytes());                           // without a scope such as %eth0
        if (parts.Length == 1) return ip.ToString();
        var bytes = ip.GetAddressBytes();
        if (!int.TryParse(parts[1], System.Globalization.NumberStyles.None, null, out var bits) || bits > bytes.Length * 8 || bits < (bytes.Length == 4 ? 8 : 32)) return null;
        for (var i = 0; i < bytes.Length; i++)
        {
            var keep = Math.Clamp(bits - i * 8, 0, 8);
            bytes[i] &= (byte)(0xFF << (8 - keep));
        }
        return $"{new IPAddress(bytes)}/{bits}";
    }

    // The user name takes as much as it can, so whatever it contains, the address after it is the real one.
    [GeneratedRegex(@"^Accepted (\S+) for (.+) from (\S+) port \d+(?: ssh\d?)?(?:: \S+ \S+(?: .*)?)?$")]
    private static partial Regex Accepted();

    [GeneratedRegex(@"^(?:error: PAM: )?Failed (\S+) for (?:invalid user )?(.*) from (\S+) port \d+(?: ssh\d?)?(?:: \S+ \S+)?$")]
    private static partial Regex Failed();

    [GeneratedRegex(@"^(?:Connection (?:closed|reset) by|Disconnected from) (?:authenticating|invalid) user (.*) (\S+) port \d+ \[preauth\]$")]
    private static partial Regex Gone();
}

/// <summary>Addresses the user has confirmed. In a file of its own, so the command line and the app do not overwrite each other's settings.</summary>
public sealed class KnownSshAddresses(AppData data)
{
    private string File => Path.Combine(data.Root, "ssh-known.json");

    public IReadOnlyList<string> Items => AppData.Load<List<string>>(File) ?? [];

    /// <summary>The entry as it was stored, or null when the text is not an address or network.</summary>
    public string? Add(string text)
    {
        if (SshLogins.Entry(text) is not { } entry) return null;
        AppData.Save(File, Items.Append(entry).Distinct().ToList());
        return entry;
    }

    public bool Remove(string text)
    {
        var entry = SshLogins.Entry(text) ?? text;
        var left = Items.Where(i => i != entry).ToList();
        if (left.Count == Items.Count) return false;
        AppData.Save(File, left);
        return true;
    }
}
