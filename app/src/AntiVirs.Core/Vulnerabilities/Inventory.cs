using Microsoft.Win32;

namespace AntiVirs.Core.Vulnerabilities;

public sealed record InstalledSoftware(string Name, string Version, string Publisher);

public sealed record WindowsVersion(string Key, string Label, string Build);

/// <summary>Reads what is installed from the registry. The list stays in memory on this PC.</summary>
public static class Inventory
{
    public static IReadOnlyList<InstalledSoftware> Installed()
    {
        var found = new HashSet<InstalledSoftware>();
        foreach (var (hive, view) in new[]
        {
            (RegistryHive.LocalMachine, RegistryView.Registry64), (RegistryHive.LocalMachine, RegistryView.Registry32), (RegistryHive.CurrentUser, RegistryView.Default),
        })
        {
            try
            {
                using var root = RegistryKey.OpenBaseKey(hive, view);
                using var list = root.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall");
                foreach (var id in list?.GetSubKeyNames() ?? [])
                {
                    using var key = list!.OpenSubKey(id);
                    if (key?.GetValue("DisplayName") is not string name || string.IsNullOrWhiteSpace(name)) continue;
                    if (key.GetValue("SystemComponent") is 1 || key.GetValue("ParentKeyName") is string { Length: > 0 }) continue;
                    found.Add(new(name.Trim(), (key.GetValue("DisplayVersion") as string ?? "").Trim(), (key.GetValue("Publisher") as string ?? "").Trim()));
                }
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException) { }
        }
        return [.. found.OrderBy(s => s.Name, StringComparer.CurrentCultureIgnoreCase)];
    }

    /// <summary>Null on Windows Server and on releases without a version name, which the feed does not cover.</summary>
    public static WindowsVersion? Windows()
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
        if (key?.GetValue("InstallationType") as string != "Client") return null;
        var release = key.GetValue("DisplayVersion") as string ?? key.GetValue("ReleaseId") as string;
        if (string.IsNullOrEmpty(release) || !int.TryParse(key.GetValue("CurrentBuildNumber") as string, out var build)) return null;
        var generation = build >= 22000 ? 11 : 10;
        return new($"microsoft:windows_{generation}_{release.ToLowerInvariant()}", $"Windows {generation} {release}", $"10.0.{build}.{key.GetValue("UBR") ?? 0}");
    }
}
