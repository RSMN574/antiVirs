using System.Collections.Concurrent;
using AntiVirs.Core.Monitoring;
using AntiVirs.Core.Scanning;

namespace AntiVirs.Tests;

public sealed class LinuxMonitoringTests : IDisposable
{
    private readonly Sandbox box = new();
    public void Dispose() => box.Dispose();

    [Fact]
    public async Task NewFileIsReportedAfterItIsComplete()
    {
        box.MarkAsMalware("evil"u8.ToArray());
        var found = new ConcurrentQueue<Detection>();
        using var protection = new ProtectionService(box.Scanner, box.Settings, box.Data);
        protection.ThreatFound += found.Enqueue;
        protection.Start([box.Files]);
        Directory.CreateDirectory(Path.Combine(box.Files, "new folder"));
        await Task.Delay(300);
        using (var file = File.Create(Path.Combine(box.Files, "new folder", "late.sh")))
        {
            file.Write("ev"u8);
            file.Flush();
            await Task.Delay(2000);
            Assert.Empty(found);
            file.Write("il"u8);
        }
        Assert.True(await Linux.Until(() => !found.IsEmpty));
        Assert.EndsWith("late.sh", found.Single().Path);
    }

    /// <summary>/tmp always holds private folders of system services.</summary>
    [Fact]
    [System.Runtime.Versioning.UnsupportedOSPlatform("windows")]
    public async Task PrivateFoldersOfOthersDoNotStopTheRest()
    {
        var closed = Enumerable.Range(0, 5).Select(i => Path.Combine(box.Files, "closed" + i)).ToList();
        foreach (var folder in closed) Directory.CreateDirectory(folder, UnixFileMode.None);
        Directory.CreateDirectory(Path.Combine(box.Files, "open", "deep"));
        try
        {
            var log = new ConcurrentQueue<string>();
            var found = new ConcurrentQueue<string>();
            using var monitor = new FileMonitor([box.Files], found.Enqueue, log.Enqueue);
            await Task.Delay(1000);
            box.Write("open/deep/new.sh", "echo");
            Assert.True(await Linux.Until(() => found.Any(f => f.EndsWith("deep/new.sh")), 8), string.Join("\n", log));
            Assert.Empty(log);
        }
        finally { foreach (var folder in closed) File.SetUnixFileMode(folder, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute); }
    }

    /// <summary>Needs a low limit, which run-tests.sh sets inside a separate user namespace. The system is not touched.</summary>
    [FactWhen("ANTIVIRS_FEW_WATCHES")]
    public async Task RunningOutOfWatchesNamesTheFolder()
    {
        for (var i = 0; i < 60; i++) Directory.CreateDirectory(Path.Combine(box.Files, "d" + i));
        var log = new ConcurrentQueue<string>();
        using var monitor = new FileMonitor([box.Files], _ => { }, log.Enqueue);
        Assert.True(await Linux.Until(() => monitor.Incomplete.Count > 0, 5), string.Join("\n", log));
        Assert.Equal([box.Files], monitor.Incomplete);
        await Task.Delay(1500);
        Assert.True(log.Count < 80, $"{log.Count} messages");
    }
}
