using AntiVirs.Core.Remote;
using AntiVirs.Core.Storage;

namespace AntiVirs.Tests;

/// <summary>Runs on Windows and Linux.</summary>
public class SshTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 26, 12, 0, 0, TimeSpan.FromHours(8));

    [Theory]
    [InlineData("Accepted publickey for amy from 203.0.113.5 port 50022 ssh2: ED25519 SHA256:abc", SshOutcome.Success, "amy", "203.0.113.5", "publickey")]
    [InlineData("Accepted password for amy from 2001:DB8::1 port 1 ssh2", SshOutcome.Success, "amy", "2001:db8::1", "password")]
    [InlineData("sshd: Accepted password for pc\\amy from ::ffff:192.168.1.9 port 1 ssh2", SshOutcome.Success, "pc\\amy", "192.168.1.9", "password")]
    [InlineData("Failed password for invalid user admin from 198.51.100.7 port 2 ssh2", SshOutcome.Failure, "admin", "198.51.100.7", "password")]
    [InlineData("Failed password for root from 198.51.100.7 port 2 ssh2", SshOutcome.Failure, "root", "198.51.100.7", "password")]
    [InlineData("Connection closed by authenticating user root 198.51.100.7 port 2 [preauth]", SshOutcome.Dropped, "root", "198.51.100.7", "")]
    [InlineData("Connection closed by invalid user  198.51.100.7 port 2 [preauth]", SshOutcome.Dropped, "", "198.51.100.7", "")]
    // The other side chose these names. The last address is the real one.
    [InlineData("Failed password for invalid user x from 1.1.1.1 port 1 ssh2 from 198.51.100.7 port 2 ssh2", SshOutcome.Failure, "x from 1.1.1.1 port 1 ssh2", "198.51.100.7", "password")]
    [InlineData("Failed password for invalid user Accepted password for amy from 1.1.1.1 from 198.51.100.7 port 2 ssh2", SshOutcome.Failure, "Accepted password for amy from 1.1.1.1", "198.51.100.7", "password")]
    public void Reads_the_messages_of_the_server(string message, SshOutcome outcome, string user, string address, string method) =>
        Assert.Equal(new SshEvent(Now, outcome, user, address, method), SshLogins.Parse(Now, message));

    [Theory]
    [InlineData("Failed none for invalid user admin from 198.51.100.7 port 2 ssh2")]       // only asks which ways there are
    [InlineData("Server listening on 0.0.0.0 port 22.")]
    [InlineData("Invalid user Accepted password for amy from 1.1.1.1 port 1 ssh2 from 198.51.100.7 port 2")]
    [InlineData("")]
    public void Ignores_everything_else(string message) => Assert.Null(SshLogins.Parse(Now, message));

    private static SshEvent Event(SshOutcome outcome, string address, int minutesAgo, string method = "password") => new(Now.AddMinutes(-minutesAgo), outcome, "amy", address, method);

    [Fact]
    public void Marks_addresses_that_are_not_known()
    {
        var report = SshLogins.Analyse(
            [Event(SshOutcome.Success, "203.0.113.5", 5), Event(SshOutcome.Success, "192.168.1.20", 4), Event(SshOutcome.Success, "127.0.0.1", 3), Event(SshOutcome.Failure, "198.51.100.7", 2)],
            [new("amy", "192.168.1.20", Now)], ["192.168.1.0/24"], current: "192.168.1.20");
        Assert.Equal(["203.0.113.5"], report.LoggedIn.Where(a => a.Unknown).Select(a => a.Address));
        var home = report.LoggedIn.Single(a => a.Address == "192.168.1.20");
        Assert.True(home is { Known: true, Current: true, Active: true, IsPrivate: true, Logins: 1 });
        Assert.Equal(["198.51.100.7"], report.Attackers.Select(a => a.Address));
        Assert.True(report.HasUnknown);
    }

    [Fact]
    public void An_open_connection_counts_even_without_a_log()
    {
        var report = SshLogins.Analyse([], [new("amy", "203.0.113.5", Now)], []);
        Assert.True(Assert.Single(report.LoggedIn) is { Unknown: true, Active: true, Logins: 0 });
    }

    [Fact]
    public void Many_failures_before_a_password_login_look_like_guessing()
    {
        var failures = Enumerable.Range(0, 6).Select(i => Event(SshOutcome.Failure, "203.0.113.5", 20 + i)).ToList();
        SshAddress With(SshEvent login) => SshLogins.Analyse([.. failures, login], [], []).LoggedIn.Single();
        Assert.True(With(Event(SshOutcome.Success, "203.0.113.5", 10)).Guessed);
        Assert.False(With(Event(SshOutcome.Success, "203.0.113.5", 30)).Guessed);                  // the failures came later
        Assert.False(With(Event(SshOutcome.Success, "203.0.113.5", 10, "publickey")).Guessed);     // a key cannot be guessed
    }

    [Theory]
    [InlineData("203.0.113.5", "203.0.113.5")]
    [InlineData(" 192.168.1.77/24 ", "192.168.1.0/24")]
    [InlineData("::ffff:203.0.113.5", "203.0.113.5")]
    [InlineData("2001:DB8:1::5/48", "2001:db8:1::/48")]
    [InlineData("0.0.0.0/0", null)]
    [InlineData("::/0", null)]
    [InlineData("1.2.3.4/33", null)]
    [InlineData("1.2.3.4/-1", null)]
    [InlineData("1.2.3", null)]
    [InlineData("12345", null)]
    [InlineData("example.com", null)]
    [InlineData("", null)]
    public void Accepts_addresses_and_sensible_networks(string text, string? expected) => Assert.Equal(expected, SshLogins.Entry(text));

    [Fact]
    public void Remembers_known_addresses()
    {
        using var box = new Sandbox();
        var known = new KnownSshAddresses(box.Data);
        Assert.Empty(known.Items);
        Assert.Equal("192.168.1.0/24", known.Add("192.168.1.5/24"));
        known.Add("192.168.1.0/24");
        Assert.Null(known.Add("nonsense"));
        Assert.Equal(["192.168.1.0/24"], new KnownSshAddresses(new AppData(box.Data.Root)).Items);
        Assert.False(known.Remove("1.2.3.4"));
        Assert.True(known.Remove("192.168.1.0/24"));
        Assert.Empty(known.Items);
    }
}
