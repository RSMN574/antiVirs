using System.Runtime.InteropServices;

namespace AntiVirs.Core.Privacy;

/// <summary>Turns \Device\HarddiskVolume3\x into C:\x.</summary>
public static unsafe partial class DevicePaths
{
    private static volatile (string Device, string Drive)[] map = Load();
    private static long loaded = Environment.TickCount64;

    public static string? ToDrive(string path)
    {
        if (!path.StartsWith(@"\device\", StringComparison.OrdinalIgnoreCase)) return path.Length > 2 && path[1] == ':' ? path : null;
        if (Find(path) is { } found) return found;
        if (Environment.TickCount64 - Interlocked.Read(ref loaded) < 30000) return null;
        Interlocked.Exchange(ref loaded, Environment.TickCount64);          // perhaps a drive was plugged in
        map = Load();
        return Find(path);
    }

    private static string? Find(string path)
    {
        foreach (var (device, drive) in map)
            if (path.Length > device.Length && path[device.Length] == '\\' && path.StartsWith(device, StringComparison.OrdinalIgnoreCase))
                return drive + path[device.Length..];
        return null;
    }

    private static (string, string)[] Load()
    {
        var list = new List<(string, string)>();
        var buffer = stackalloc char[512];
        foreach (var letter in Environment.GetLogicalDrives())
        {
            var drive = letter[..2];
            if (QueryDosDevice(drive, buffer, 512) > 0) list.Add((new string(buffer), drive));
        }
        return [.. list];
    }

    [LibraryImport("kernel32.dll", EntryPoint = "QueryDosDeviceW", StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint QueryDosDevice(string name, char* target, uint size);
}
