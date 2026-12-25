using System.Diagnostics;
using System.Runtime.InteropServices;
using AntiVirs.Core.Scanning;
using AntiVirs.Core.Storage;

namespace AntiVirs.Core.Quarantine;

public sealed record FileUser(int ProcessId, string Name, bool IsWindows, DateTime StartedUtc);

/// <summary>Finds which programs hold a file, using the Restart Manager.</summary>
public static unsafe partial class FileUsers
{
    public static IReadOnlyList<FileUser> Of(string path)
    {
        var key = stackalloc char[33];
        if (RmStartSession(out var session, 0, key) != 0) return [];
        try
        {
            fixed (char* name = path)
            {
                var pointer = (nint)name;
                if (RmRegisterResources(session, 1, &pointer, 0, 0, 0, 0) != 0) return [];
            }
            uint needed, count = 32, reasons;
            var list = new RM_PROCESS_INFO[count];
            fixed (RM_PROCESS_INFO* p = list)
                if (RmGetList(session, &needed, &count, p, &reasons) != 0) return [];
            var users = new List<FileUser>();
            foreach (ref var info in list.AsSpan(0, (int)count))
            {
                var program = ScanTargets.ProcessPath((int)info.ProcessId);
                fixed (char* app = info.AppName)
                    users.Add(new FileUser((int)info.ProcessId, program is null ? new string(app) : Path.GetFileName(program),
                        program is null || PathRules.IsWindowsPath(program), DateTime.FromFileTimeUtc(info.StartTime)));
            }
            return users;
        }
        finally { _ = RmEndSession(session); }
    }

    /// <summary>End the programs that hold a file. Only after a separate confirmation, and never a Windows process.</summary>
    public static bool Stop(IReadOnlyList<FileUser> users)
    {
        if (users.Count == 0 || users.Any(u => u.IsWindows || u.ProcessId == Environment.ProcessId)) return false;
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

    [StructLayout(LayoutKind.Sequential, Pack = 4)]
    private struct RM_PROCESS_INFO
    {
        public uint ProcessId;
        public long StartTime;
        public fixed char AppName[256];
        public fixed char ServiceShortName[64];
        public int ApplicationType;
        public uint AppStatus, TSSessionId;
        public int Restartable;
    }

    [LibraryImport("rstrtmgr.dll")]
    private static partial int RmStartSession(out uint session, int flags, char* key);

    [LibraryImport("rstrtmgr.dll")]
    private static partial int RmRegisterResources(uint session, uint files, nint* names, uint apps, nint appList, uint services, nint serviceList);

    [LibraryImport("rstrtmgr.dll")]
    private static partial int RmGetList(uint session, uint* needed, uint* count, RM_PROCESS_INFO* list, uint* reasons);

    [LibraryImport("rstrtmgr.dll")]
    private static partial int RmEndSession(uint session);
}
