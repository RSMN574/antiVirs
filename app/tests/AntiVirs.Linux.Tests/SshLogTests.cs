using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using AntiVirs.Core.Remote;

namespace AntiVirs.Tests;

public class SshLogTests
{
    private static readonly DateTimeOffset Now = new(new DateTime(2026, 1, 5, 12, 0, 0));

    [Fact]
    public void Reads_both_date_formats_of_auth_log()
    {
        var iso = SshLog.Split("2026-01-04T10:00:00.123456+08:00 host sshd-session[812]: Accepted password for amy from 203.0.113.5 port 1 ssh2", Now)!.Value;
        Assert.Equal(DateTimeOffset.Parse("2026-01-04T10:00:00.123456+08:00"), iso.Time);
        Assert.StartsWith("Accepted password", iso.Message);

        var old = SshLog.Split("Dec 30 23:59:59 host sshd[812]: Failed password for root from 1.2.3.4 port 1 ssh2", Now)!.Value;
        Assert.Equal(new DateTime(2025, 12, 30, 23, 59, 59), old.Time.DateTime);            // the year is not in the line
        Assert.Equal(new DateTime(2026, 1, 5, 1, 2, 3), SshLog.Split("Jan  5 01:02:03 host sshd[8]: x", Now)!.Value.Time.DateTime);
    }

    [Fact]
    public void Lines_of_other_programs_are_not_the_servers()
    {
        Assert.Null(SshLog.Split("Jan  5 01:02:03 host logger: sshd[1]: Accepted password for amy from 1.2.3.4 port 1 ssh2", Now)!.Value.Message);
        Assert.Null(SshLog.Split("garbage", Now));
    }

    [Fact]
    public void Reads_journal_entries_also_with_odd_bytes()
    {
        const string text = "Failed password for invalid user \\u00e9 from 1.2.3.4 port 1 ssh2";
        Assert.Equal("1.2.3.4", SshLog.FromJournal($$"""{"__REALTIME_TIMESTAMP":"1767585600000000","MESSAGE":"{{text}}"}""")!.Address);
        var bytes = string.Join(',', Encoding.Latin1.GetBytes("Accepted password for \u001b[2J\u00ff from 1.2.3.4 port 1 ssh2"));
        var entry = SshLog.FromJournal($$"""{"__REALTIME_TIMESTAMP":"1767585600000000","MESSAGE":[{{bytes}}]}""")!;
        Assert.Equal((SshOutcome.Success, "1.2.3.4", DateTimeOffset.FromUnixTimeSeconds(1767585600)), (entry.Outcome, entry.Address, entry.Time));
        Assert.Null(SshLog.FromJournal("{\"MESSAGE\":null}"));
        Assert.Null(SshLog.FromJournal("not json"));
    }

    [Theory]
    [InlineData(Architecture.X64, 384, 340, 348)]
    [InlineData(Architecture.Arm64, 400, 344, 360)]
    public void Reads_terminal_logins(Architecture architecture, int size, int timeAt, int addressAt)
    {
        byte[] Record(short type, string line, string user, string address, DateTimeOffset time)
        {
            var record = new byte[size];
            BinaryPrimitives.WriteInt16LittleEndian(record, type);
            Encoding.ASCII.GetBytes(line, record.AsSpan(8));
            Encoding.ASCII.GetBytes(user, record.AsSpan(44));
            BinaryPrimitives.WriteInt32LittleEndian(record.AsSpan(timeAt), (int)time.ToUnixTimeSeconds());
            IPAddress.Parse(address).GetAddressBytes().CopyTo(record, addressAt);
            return record;
        }
        using var box = new Sandbox();
        var file = box.Write("wtmp", [.. Record(7, "pts/0", "amy", "203.0.113.5", Now), .. Record(7, "tty1", "bob", "0.0.0.0", Now), .. Record(8, "pts/0", "", "203.0.113.5", Now),
            .. Record(7, "pts/1", "eve", "2001:db8::1", Now), .. Record(7, "pts/1", "old", "1.2.3.4", Now.AddDays(-60)), 1, 2, 3]);
        Assert.Equal([("amy", "203.0.113.5"), ("eve", "2001:db8::1")], SshLog.ReadTerminalLogins(file, Now.AddDays(-30), architecture)!.Select(e => (e.User, e.Address)));
        Assert.Null(SshLog.ReadTerminalLogins(file + "-missing", Now));
    }

    [Fact]
    public void Reads_open_sessions()
    {
        using var box = new Sandbox();
        box.Write("sessions/3", "UID=1000\nUSER=amy\nACTIVE=1\nSTATE=active\nREMOTE=1\nREMOTE_HOST=203.0.113.5\nSERVICE=sshd\nREALTIME=1767585600000000\n");
        box.Write("sessions/4", "USER=amy\nSTATE=closing\nREMOTE=1\nREMOTE_HOST=203.0.113.6\nSERVICE=sshd\n");
        box.Write("sessions/5", "USER=amy\nSTATE=active\nREMOTE=0\nSERVICE=gdm-password\n");
        Assert.Equal(new SshSession("amy", "203.0.113.5", DateTimeOffset.FromUnixTimeSeconds(1767585600)), Assert.Single(SshLog.Sessions(Path.Combine(box.Files, "sessions"))));
        Assert.Empty(SshLog.Sessions("/nonexistent"));
    }
}
