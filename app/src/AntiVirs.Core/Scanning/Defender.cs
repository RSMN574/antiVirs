using System.Diagnostics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Microsoft.Win32;

namespace AntiVirs.Core.Scanning;

public sealed record DefenderStatus(bool Installed, bool? ProtectionHealthy, string SignatureVersion, DateTimeOffset? SignatureDate);

public sealed record DefenderScan(bool Completed, IReadOnlyList<(string Path, string Threat)> Threats);

/// <summary>Reads Defender's state and runs report-only scans. Never changes a setting or removes a file.</summary>
public static partial class Defender
{
    public static DefenderStatus Status()
    {
        string version = "";
        DateTimeOffset? date = null;
        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows Defender\Signature Updates");
            version = key?.GetValue("AVSignatureVersion") as string ?? "";
            if (key?.GetValue("AVSignatureApplied") is byte[] { Length: 8 } raw)
                date = DateTimeOffset.FromFileTime(BitConverter.ToInt64(raw));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or System.Security.SecurityException or ArgumentException) { }
        bool? healthy = null;
        try { if (WscGetSecurityProviderHealth(4, out var health) == 0) healthy = health == 0; }      // 4 = antivirus, 0 = good
        catch (DllNotFoundException) { }
        return new(FindCommandLine() is not null, healthy, version, date);
    }

    public static string? FindCommandLine()
    {
        var platform = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), @"Microsoft\Windows Defender\Platform");
        IEnumerable<string> candidates = [];
        try
        {
            candidates = Directory.EnumerateDirectories(platform)
                .OrderByDescending(d => Version.TryParse(Path.GetFileName(d).Split('-')[0], out var v) ? v : new Version())
                .Select(d => Path.Combine(d, "MpCmdRun.exe"));
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        return candidates.Append(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"Windows Defender\MpCmdRun.exe"))
            .FirstOrDefault(File.Exists);
    }

    public static async Task<DefenderScan> ScanAsync(string path, CancellationToken cancel)
    {
        var tool = FindCommandLine();
        if (tool is null || !Authenticode.Check(tool).IsMicrosoft) return new(false, []);
        var start = new ProcessStartInfo(tool) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        // A trailing backslash would escape the closing quote of the argument.
        var target = path.Length > 3 ? Path.TrimEndingDirectorySeparator(path) : path;
        foreach (var argument in new[] { "-Scan", "-ScanType", "3", "-File", target, "-DisableRemediation" }) start.ArgumentList.Add(argument);
        using var process = Process.Start(start);
        if (process is null) return new(false, []);
        try
        {
            var output = process.StandardOutput.ReadToEndAsync(cancel);
            _ = process.StandardError.ReadToEndAsync(cancel);
            await process.WaitForExitAsync(cancel);
            var threats = Parse(await output);
            return new(process.ExitCode == 0 || threats.Count > 0, threats);
        }
        catch (OperationCanceledException)
        {
            try { process.Kill(); } catch (Exception e) when (e is InvalidOperationException or System.ComponentModel.Win32Exception) { }
            throw;
        }
    }

    internal static IReadOnlyList<(string Path, string Threat)> Parse(string output)
    {
        var threats = new List<(string, string)>();
        var name = "";
        foreach (var line in output.Split('\n'))
        {
            var match = OutputLine().Match(line);
            if (!match.Success) continue;
            var value = match.Groups[2].Value.Trim();
            if (match.Groups[1].Value.Equals("Threat", StringComparison.OrdinalIgnoreCase)) name = value;
            else if (name.Length > 0)
            {
                var file = value.Split("->")[0];                    // archive.zip->inner.exe
                if (!threats.Any(t => t.Item1.Equals(file, StringComparison.OrdinalIgnoreCase))) threats.Add((file, name));
            }
        }
        return threats;
    }

    [GeneratedRegex(@"^\s*(Threat|file|containerfile)\s*:\s*(.+?)\s*$", RegexOptions.IgnoreCase)]
    private static partial Regex OutputLine();

    [LibraryImport("wscapi.dll")]
    private static partial int WscGetSecurityProviderHealth(uint providers, out int health);
}
