using System.Diagnostics;

namespace AntiVirs.Core.Quarantine;

public sealed record FileUser(int ProcessId, string Name, bool IsSystem, DateTime StartedUtc);

public static partial class FileUsers
{
    /// <summary>End the programs that hold a file. Only after a separate confirmation, and never a process of the system.</summary>
    public static bool Stop(IReadOnlyList<FileUser> users)
    {
        if (users.Count == 0 || users.Any(u => u.IsSystem || u.ProcessId == Environment.ProcessId)) return false;
        foreach (var user in users)
        {
            try
            {
                using var process = Process.GetProcessById(user.ProcessId);
                // The id may have been reused since the list was made.
                if (Math.Abs((process.StartTime.ToUniversalTime() - user.StartedUtc).TotalSeconds) > 1) continue;
                process.Kill();
                if (!process.WaitForExit(5000)) return false;
            }
            catch (ArgumentException) { /* already gone */ }
            catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception) { return false; }
        }
        return true;
    }
}
