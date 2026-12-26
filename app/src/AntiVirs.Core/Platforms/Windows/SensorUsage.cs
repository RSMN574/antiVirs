using AntiVirs.Core.Scanning;
using Microsoft.Win32;

namespace AntiVirs.Core.Privacy;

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

    /// <summary>Whether the system can tell at all. Windows always keeps these records.</summary>
    public static bool Available => true;
    public const string Covered = "相機、麥克風、位置與螢幕擷取";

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
