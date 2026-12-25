using System.Collections.Concurrent;
using AntiVirs.Core.Monitoring;
using AntiVirs.Core.Scanning;
using AntiVirs.Core.Storage;

namespace AntiVirs.Tests;

/// <summary>Each test waits for real file events, so each group is its own class and they run side by side.</summary>
public abstract class MonitoringBase : IDisposable
{
    protected static readonly byte[] Bad = "evil()"u8.ToArray();
    protected readonly Sandbox box = new();
    protected readonly ProtectionService service;
    private readonly BlockingCollection<Detection> found = [];

    protected MonitoringBase()
    {
        box.MarkAsMalware(Bad);
        service = new ProtectionService(box.Scanner, box.Settings, box.Data);
        service.ThreatFound += found.Add;
        service.Start([box.Files]);
    }

    public void Dispose() { service.Dispose(); box.Dispose(); }

    protected Detection? Next(int seconds = 10) => found.TryTake(out var d, TimeSpan.FromSeconds(seconds)) ? d : null;
}

public sealed class NewFileTests : MonitoringBase
{
    [Fact]
    public void NewFileIsReportedOnce()
    {
        var path = box.Write(@"sub\new.js", Bad);
        Assert.Equal(path, Next()?.Path);
        File.SetLastWriteTimeUtc(path, DateTime.UtcNow);
        Assert.Null(Next(2));
    }
}

public sealed class DownloadTests : MonitoringBase
{
    [Fact]
    public void FinishedDownloadIsReportedUnderItsFinalName()
    {
        var partial = box.Write("setup.js.crdownload", Bad);
        Assert.Null(Next(2));
        File.Move(partial, Path.Combine(box.Files, "setup.js"));
        Assert.EndsWith("setup.js", Next()?.Path);
    }
}

public sealed class SlowWriterTests : MonitoringBase
{
    [Fact]
    public void FileIsCheckedAfterTheWriterCloses()
    {
        var path = Path.Combine(box.Files, "slow.js");
        using (var writer = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.Read))
        {
            writer.Write(Bad.AsSpan(0, 3));
            writer.Flush();
            Assert.Null(Next(2));
            writer.Write(Bad.AsSpan(3));
        }
        Assert.Equal(path, Next()?.Path);
    }
}

public sealed class ChangedFileTests : MonitoringBase
{
    [Fact]
    public void CleanFileThatTurnsBadIsReported()
    {
        var path = box.Write("tool.js", "fine()");
        Assert.Null(Next(2));
        File.WriteAllBytes(path, Bad);
        Assert.Equal(path, Next()?.Path);
    }
}

public sealed class RestartTests : MonitoringBase
{
    [Fact]
    public void StoppedServiceIsSilentAndCanRestart()
    {
        service.Stop();
        box.Write("a.js", Bad);
        Assert.Null(Next(2));
        service.Start([box.Files]);
        box.Write("b.js", Bad);
        Assert.EndsWith("b.js", Next()?.Path);
    }

    [Fact]
    public void HistorySurvivesABrokenLine()
    {
        var history = new History(box.Data);
        history.Add("scan", "first");
        File.AppendAllText(box.Data.HistoryFile, "{\"time\":\n");
        history.Add("scan", "second");
        Assert.Equal(["second", "first"], history.Latest(10).Select(h => h.Title));
    }
}
