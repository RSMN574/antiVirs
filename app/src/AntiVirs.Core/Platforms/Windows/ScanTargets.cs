using System.Diagnostics;
using System.IO.Enumeration;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using AntiVirs.Core.Storage;
using Microsoft.Win32;

namespace AntiVirs.Core.Scanning;

public static partial class ScanTargets
{
    public static string Downloads => KnownFolder(new Guid("374DE290-123F-4565-9164-39C4925E467B"))
        ?? Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");

    public static IReadOnlyList<string> StartupFolders { get; } =
        [Environment.GetFolderPath(Environment.SpecialFolder.Startup), Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup)];

    /// <summary>Folders where new files usually arrive.</summary>
    public static IReadOnlyList<string> UserFolders => [.. new[]
        { Downloads, Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory), Path.GetTempPath() }
        .Concat(StartupFolders).Where(Directory.Exists).Distinct(StringComparer.OrdinalIgnoreCase)];

    /// <summary>Quick scan: user folders, loose files in AppData, autostart programs and what is running now.</summary>
    public static (IReadOnlyList<string> Folders, IReadOnlyList<string> Files) Quick()
    {
        var files = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        files.UnionWith(RunningPrograms());
        files.UnionWith(Autostart().Select(a => a.Program).OfType<string>());
        foreach (var folder in new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        })
        {
            try { files.UnionWith(Directory.EnumerateFiles(folder)); }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        }
        return (UserFolders, [.. files]);
    }

    public static IReadOnlyList<string> FixedDrives() =>
        [.. DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed && d.IsReady).Select(d => d.RootDirectory.FullName)];

    /// <summary>OneDrive folders are reparse points too, but only real links have a target.</summary>
    internal static bool Enter(ref FileSystemEntry folder) =>
        (folder.Attributes & FileAttributes.ReparsePoint) == 0 || folder.ToFileSystemInfo().LinkTarget is null;

    internal static bool Include(ref FileSystemEntry file) => true;

    public static IEnumerable<string> RunningPrograms()
    {
        foreach (var process in Process.GetProcesses())
        {
            using (process)
                if (ProcessPath(process.Id) is { } path) yield return path;
        }
    }

    public static unsafe string? ProcessPath(int id)
    {
        var handle = OpenProcess(0x1000, false, id);     // PROCESS_QUERY_LIMITED_INFORMATION
        if (handle == 0) return null;
        try
        {
            var buffer = new char[1024];
            var size = buffer.Length;
            fixed (char* p = buffer) return QueryFullProcessImageName(handle, 0, p, ref size) ? new string(buffer, 0, size) : null;
        }
        finally { CloseHandle(handle); }
    }

    public static IReadOnlyList<AutostartEntry> Autostart()
    {
        var entries = new List<AutostartEntry>();
        const string run = @"Software\Microsoft\Windows\CurrentVersion\Run";
        foreach (var (hive, view, label) in new[]
        {
            (RegistryHive.CurrentUser, RegistryView.Default, "HKCU"),
            (RegistryHive.LocalMachine, RegistryView.Registry64, "HKLM"),
            (RegistryHive.LocalMachine, RegistryView.Registry32, "HKLM (32 位元)"),
        })
        {
            foreach (var suffix in new[] { "", "Once" })
            {
                try
                {
                    using var root = RegistryKey.OpenBaseKey(hive, view);
                    using var key = root.OpenSubKey(run + suffix);
                    foreach (var name in key?.GetValueNames() ?? [])
                        if (key!.GetValue(name) is string { Length: > 0 } command)
                            entries.Add(new($"{label}\\…\\Run{suffix}", name, command));
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException) { }
            }
        }
        foreach (var folder in StartupFolders.Where(Directory.Exists))
        {
            try
            {
                foreach (var file in Directory.EnumerateFiles(folder))
                    if (!Path.GetFileName(file).Equals("desktop.ini", StringComparison.OrdinalIgnoreCase))
                        entries.Add(new("啟動資料夾", Path.GetFileName(file), $"\"{file}\""));
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        }
        return entries;
    }

    /// <summary>The existing file a command line starts, or null.</summary>
    public static string? ProgramFromCommand(string command)
    {
        var text = Environment.ExpandEnvironmentVariables(command).Trim();
        if (text.StartsWith('"'))
        {
            var end = text.IndexOf('"', 1);
            var quoted = end > 1 ? text[1..end] : text.Trim('"');
            return File.Exists(quoted) ? quoted : null;
        }
        foreach (Match match in ExecutableEnd().Matches(text))       // unquoted paths may contain spaces
            if (File.Exists(text[..(match.Index + match.Length)])) return text[..(match.Index + match.Length)];
        return File.Exists(text) ? text : null;
    }

    [GeneratedRegex(@"\.(exe|com|bat|cmd|scr|vbs|js|ps1)(?=\s|$|"")", RegexOptions.IgnoreCase)]
    private static partial Regex ExecutableEnd();

    private static string? KnownFolder(Guid id)
    {
        var result = SHGetKnownFolderPath(in id, 0x4000, 0, out var pointer);
        try { return result == 0 ? Marshal.PtrToStringUni(pointer) : null; }
        finally { Marshal.FreeCoTaskMem(pointer); }
    }

    [LibraryImport("shell32.dll")]
    private static partial int SHGetKnownFolderPath(in Guid id, uint flags, nint token, out nint path);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial nint OpenProcess(uint access, [MarshalAs(UnmanagedType.Bool)] bool inherit, int id);

    [LibraryImport("kernel32.dll", EntryPoint = "QueryFullProcessImageNameW", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool QueryFullProcessImageName(nint process, uint flags, char* name, ref int size);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(nint handle);
}
