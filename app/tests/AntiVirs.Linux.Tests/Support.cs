using System.Diagnostics;

namespace AntiVirs.Tests;

internal static class Linux
{
    /// <summary>A real program that no package owns once it is copied.</summary>
    public static byte[] Program { get; } = File.ReadAllBytes("/usr/bin/sleep");

    public static string Executable(this Sandbox box, string name, byte[] content)
    {
        var path = box.Write(name, content);
        if (!OperatingSystem.IsWindows()) File.SetUnixFileMode(path, (UnixFileMode)0x1ED);      // 0755
        return path;
    }

    public static string Shell(string command)
    {
        using var process = Process.Start(new ProcessStartInfo("/bin/sh", ["-c", command]) { RedirectStandardOutput = true, RedirectStandardError = true })!;
        var output = process.StandardOutput.ReadToEnd() + process.StandardError.ReadToEnd();
        process.WaitForExit();
        Assert.True(process.ExitCode == 0, output);
        return output.Trim();
    }

    public static async Task<bool> Until(Func<bool> condition, int seconds = 15)
    {
        for (var i = 0; i < seconds * 10; i++)
        {
            if (condition()) return true;
            await Task.Delay(100);
        }
        return condition();
    }
}

/// <summary>A test that only makes sense in a prepared environment. It shows up as skipped elsewhere.</summary>
public sealed class FactWhenAttribute : FactAttribute
{
    public FactWhenAttribute(string variable)
    {
        if (string.IsNullOrEmpty(Environment.GetEnvironmentVariable(variable))) Skip = $"only with {variable}";
    }
}
