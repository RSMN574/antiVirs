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
