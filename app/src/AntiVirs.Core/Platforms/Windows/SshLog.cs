using System.Diagnostics.Eventing.Reader;
using System.Net.NetworkInformation;
using Microsoft.Win32;

namespace AntiVirs.Core.Remote;

/// <summary>What the OpenSSH server of Windows logged. It is an optional feature, so most PCs have none.</summary>
public static class SshLog
{
    private const string Log = "OpenSSH/Operational";

    public static SshLogs Read(DateTimeOffset since)
    {
        bool installed;
        try { using var service = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\sshd"); installed = service is not null; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException) { installed = true; }

        var events = new List<SshEvent>();
        var covered = since;
        try
        {
            using var session = new EventLogSession();
            if (session.GetLogInformation(Log, PathType.LogName) is { RecordCount: > 0 })
            {
                using (var oldest = new EventLogReader(new EventLogQuery(Log, PathType.LogName)))
                using (var first = oldest.ReadEvent())
                    if (first?.TimeCreated is { } start && start > since) covered = start;
            }
            var query = $"*[System[TimeCreated[@SystemTime>='{since.UtcDateTime:yyyy-MM-ddTHH:mm:ss.fffZ}']]]";
            using var reader = new EventLogReader(new EventLogQuery(Log, PathType.LogName, query));
            while (reader.ReadEvent() is { } record)
                using (record)
                {
                    // The text is the last value: process, payload.
                    if (record.TimeCreated is { } time && record.Properties.Count > 0 && record.Properties[^1].Value is string message
                        && SshLogins.Parse(time, message) is { } e) events.Add(e);
                }
            return new(events, installed ? Sessions() : [], ["Windows 事件記錄 " + Log], [], installed, covered);
        }
        catch (EventLogNotFoundException) when (!installed) { return new([], [], [], [], false, since); }
        catch (Exception e) when (e is UnauthorizedAccessException or EventLogException)
        {
            return new(events, installed ? Sessions() : [], [], [$"Windows 事件記錄 {Log}：" + (e is UnauthorizedAccessException ? "需要系統管理員權限" : e.Message)], installed, covered);
        }
    }

    public static string? CurrentClient() => Environment.GetEnvironmentVariable("SSH_CLIENT") is { Length: > 0 } own ? own.Split(' ')[0] : null;

    /// <summary>Open connections to the usual port. Windows does not say which user they belong to.</summary>
    private static IReadOnlyList<SshSession> Sessions()
    {
        try
        {
            return [.. IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpConnections()
                .Where(c => c.LocalEndPoint.Port == 22 && c.State == TcpState.Established)
                .Select(c => new SshSession("", SshLogins.Normal(c.RemoteEndPoint.Address.ToString()), null))];
        }
        catch (NetworkInformationException) { return []; }
    }
}
