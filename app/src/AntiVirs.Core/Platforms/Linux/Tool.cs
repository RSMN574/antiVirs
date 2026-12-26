using System.Diagnostics;
using System.Text;

namespace AntiVirs.Core.Storage;

/// <summary>Runs programs of the system and reads what they print. Always by full path, never through a shell.</summary>
internal static class Tool
{
    private static readonly string[] Folders = ["/usr/bin", "/bin", "/usr/sbin", "/sbin"];

    /// <summary>Only the system's own folders, so a program planted in the user's PATH is never started.</summary>
    public static string? Find(string name) => Folders.Select(f => Path.Combine(f, name)).FirstOrDefault(File.Exists);

    public static ProcessStartInfo Command(string program, IEnumerable<string> arguments)
    {
        var start = new ProcessStartInfo(program, arguments)
        {
            RedirectStandardOutput = true, RedirectStandardError = true, RedirectStandardInput = true, UseShellExecute = false,
            StandardOutputEncoding = Encoding.UTF8, WorkingDirectory = "/",
        };
        start.Environment["LC_ALL"] = "C.UTF-8";
        return start;
    }

    /// <summary>Null when the program is missing or took too long.</summary>
    public static async Task<(int Code, string Output)?> RunAsync(string name, IEnumerable<string> arguments, TimeSpan limit, CancellationToken cancel = default)
    {
        if (Find(name) is not { } program) return null;
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancel);
        timeout.CancelAfter(limit);
        using var process = new Process { StartInfo = Command(program, arguments) };
        try
        {
            if (!process.Start()) return null;
            process.StandardInput.Close();
            var errors = process.StandardError.ReadToEndAsync(timeout.Token);
            var output = await process.StandardOutput.ReadToEndAsync(timeout.Token);
            await errors;
            await process.WaitForExitAsync(timeout.Token);
            return (process.ExitCode, output);
        }
        catch (System.ComponentModel.Win32Exception) { return null; }
        catch (OperationCanceledException)
        {
            try { process.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
            cancel.ThrowIfCancellationRequested();
            return null;
        }
    }

    public static (int Code, string Output)? Run(string name, IEnumerable<string> arguments, TimeSpan limit) =>
        Task.Run(() => RunAsync(name, arguments, limit)).GetAwaiter().GetResult();
}
