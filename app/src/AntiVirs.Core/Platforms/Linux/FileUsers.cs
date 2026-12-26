using System.Diagnostics;
using AntiVirs.Core.Scanning;
using AntiVirs.Core.Storage;

namespace AntiVirs.Core.Quarantine;

/// <summary>
/// Finds the programs that run from a file. Linux lets a running program's file be removed, and the program goes on,
/// so this has to be asked. Programs of other users are not visible.
/// </summary>
public static partial class FileUsers
{
    public static IReadOnlyList<FileUser> Of(string path) => Posix.Look(path) is { } info ? Of(info, path) : [];

    internal static IReadOnlyList<FileUser> Of(Posix.Info file, string path)
    {
        var users = new List<FileUser>();
        foreach (var id in ScanTargets.ProcessIds())
        {
            var runs = Posix.LookThrough($"/proc/{id}/exe") is { } program && program.SameFile(file);
            if (!runs && (ScanTargets.ProcessPath(id) is not { } host || ScanTargets.ScriptOf(id, host) != path)) continue;
            try
            {
                using var process = Process.GetProcessById(id);
                users.Add(new(id, runs ? Path.GetFileName(path) : $"{process.ProcessName}（{Path.GetFileName(path)}）",
                    Posix.Look($"/proc/{id}")?.User != Posix.User || id == 1, process.StartTime.ToUniversalTime()));
            }
            catch (Exception e) when (e is ArgumentException or InvalidOperationException or System.ComponentModel.Win32Exception) { }
        }
        return users;
    }
}
