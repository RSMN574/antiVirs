using System.Diagnostics;
using AntiVirs.Core.Scanning;
using Microsoft.Win32;

namespace AntiVirs.Core.Privacy;

public enum Sensor { Camera, Microphone, Location, Screen, Contacts }

/// <param name="App">Full path of a desktop program, or the package family name of a Store app.</param>
public sealed record SensorUse(Sensor Sensor, string App, bool Packaged, DateTimeOffset Started, DateTimeOffset? Stopped)
{
    public bool InUse => Stopped is null;
    public string Key => $"{Sensor}|{App}";
}

/// <summary>
/// Reads the usage times Windows keeps for camera, microphone, location, screen capture and contacts.
/// These are the same records that Windows settings shows. Nothing is written.
/// </summary>
public static class SensorUsage
{
    private const string Store = @"Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore";

    private static readonly (string Name, Sensor Sensor)[] Capabilities =
    [
        ("webcam", Sensor.Camera), ("microphone", Sensor.Microphone), ("location", Sensor.Location),
        ("graphicsCaptureProgrammatic", Sensor.Screen), ("graphicsCaptureWithoutBorder", Sensor.Screen), ("contacts", Sensor.Contacts),
    ];

    /// <summary>The last use by every app, newest first.</summary>
    public static IReadOnlyList<SensorUse> Read()
    {
        var uses = new List<SensorUse>();
        foreach (var hive in new[] { Registry.CurrentUser, Registry.LocalMachine })
            foreach (var (name, sensor) in Capabilities)
            {
                try
                {
                    using var root = hive.OpenSubKey($@"{Store}\{name}");
                    if (root is null) continue;
                    Collect(root, sensor, packaged: true, uses);
                    using var desktop = root.OpenSubKey("NonPackaged");
                    if (desktop is not null) Collect(desktop, sensor, packaged: false, uses);
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException) { }
            }
        // Two capabilities can both mean screen capture. Keep the one in use, else the newest.
        var latest = uses.GroupBy(u => u.Key, StringComparer.OrdinalIgnoreCase)
            .Select(g => g.OrderByDescending(u => u.InUse).ThenByDescending(u => u.Started).First()).ToList();
        if (latest.Any(u => u is { InUse: true, Packaged: false }))
        {
            var running = ScanTargets.RunningPrograms().ToHashSet(StringComparer.OrdinalIgnoreCase);
            latest = [.. latest.Select(u => Settle(u, BootTime, running.Contains))];
        }
        return [.. latest.OrderByDescending(u => u.InUse).ThenByDescending(u => u.Started)];
    }

    private static DateTimeOffset BootTime => DateTimeOffset.Now - TimeSpan.FromMilliseconds(Environment.TickCount64);

    /// <summary>A program that crashed, or a restart, leaves "in use" behind. Its true end is unknown, so use the start.</summary>
    internal static SensorUse Settle(SensorUse use, DateTimeOffset boot, Func<string, bool> isRunning) =>
        use.InUse && (use.Started < boot || !use.Packaged && !isRunning(use.App)) ? use with { Stopped = use.Started } : use;

    private static void Collect(RegistryKey parent, Sensor sensor, bool packaged, List<SensorUse> uses)
    {
        foreach (var name in parent.GetSubKeyNames())
        {
            if (packaged && name == "NonPackaged") continue;
            using var key = parent.OpenSubKey(name);
            if (Parse(sensor, name, packaged, key?.GetValue("LastUsedTimeStart") as long?, key?.GetValue("LastUsedTimeStop") as long?) is { } use) uses.Add(use);
        }
    }

    internal static SensorUse? Parse(Sensor sensor, string keyName, bool packaged, long? start, long? stop)
    {
        if (start is not > 0) return null;                                  // never used
        try
        {
            return new(sensor, packaged ? keyName : keyName.Replace('#', '\\'), packaged, DateTimeOffset.FromFileTime(start.Value),
                stop is null or 0 ? null : DateTimeOffset.FromFileTime(stop.Value));
        }
        catch (ArgumentOutOfRangeException) { return null; }
    }
}

/// <summary>Names people recognise, and whether the program is signed.</summary>
public static class ProgramNames
{
    public static string Of(string program)
    {
        try
        {
            var info = FileVersionInfo.GetVersionInfo(program);
            if (!string.IsNullOrWhiteSpace(info.FileDescription)) return info.FileDescription.Trim();
        }
        catch (Exception e) when (e is IOException or ArgumentException) { }
        return Path.GetFileName(program);
    }

    public static string OfPackage(string family)
    {
        try
        {
            var package = new Windows.Management.Deployment.PackageManager().FindPackagesForUser("", family).FirstOrDefault();
            if (package is { DisplayName.Length: > 0 }) return package.DisplayName;
        }
        catch (Exception e) when (e is System.Runtime.InteropServices.COMException or UnauthorizedAccessException or ArgumentException) { }
        return family.Split('_')[0];
    }
}
