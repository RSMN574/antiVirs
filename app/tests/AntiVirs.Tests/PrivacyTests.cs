using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Text;
using AntiVirs.Core.Privacy;

namespace AntiVirs.Tests;

public sealed class SensorTests
{
    private static readonly DateTimeOffset Noon = new(2026, 12, 25, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void RecordWithoutAnEndIsInUse()
    {
        var use = SensorUsage.Parse(Sensor.Camera, @"C:#Apps#call.exe", packaged: false, Noon.ToFileTime(), 0)!;
        Assert.Equal((@"C:\Apps\call.exe", true, Noon), (use.App, use.InUse, use.Started.ToUniversalTime()));
        Assert.False(SensorUsage.Parse(Sensor.Camera, "x", true, Noon.ToFileTime(), Noon.AddMinutes(1).ToFileTime())!.InUse);
    }

    [Theory]
    [InlineData(null)]
    [InlineData(0L)]
    [InlineData(-5L)]
    [InlineData(long.MaxValue)]
    public void NeverUsedOrDamagedRecordsAreSkipped(long? start) => Assert.Null(SensorUsage.Parse(Sensor.Location, "x", true, start, 0));

    [Fact]
    public void InUseLeftBehindByACrashOrRestartIsNotBelieved()
    {
        var use = new SensorUse(Sensor.Microphone, @"C:\a.exe", false, Noon, null);
        Assert.True(SensorUsage.Settle(use, Noon.AddHours(-1), _ => true).InUse);
        Assert.False(SensorUsage.Settle(use, Noon.AddHours(-1), _ => false).InUse);
        Assert.False(SensorUsage.Settle(use, Noon.AddHours(1), _ => true).InUse);
    }

    [Fact]
    public void OnlyNewUsesAreReported()
    {
        var old = new SensorUse(Sensor.Camera, "old", true, Noon, Noon.AddMinutes(1));
        var active = new SensorUse(Sensor.Camera, "active", true, Noon, null);
        Assert.Equal([active], PrivacyMonitor.Started([], [old, active], baseline: true));
        Assert.Empty(PrivacyMonitor.Started([old, active], [old, active with { Stopped = Noon.AddMinutes(2) }], baseline: false));
        var again = old with { Started = Noon.AddHours(1), Stopped = null };
        Assert.Equal([again], PrivacyMonitor.Started([old, active], [again, active], baseline: false));
    }

    [Fact]
    public void RealRecordsCanBeRead() => Assert.All(SensorUsage.Read(), u => Assert.NotEmpty(u.App));
}

public sealed class DocumentRuleTests
{
    [Theory]
    [InlineData(@"D:\tools\x.exe", @"C:\Users\a\Documents\report.docx", FileInterest.Document)]
    [InlineData(@"D:\tools\x.exe", @"D:\work\keys.kdbx", FileInterest.Document)]
    [InlineData(@"C:\Users\a\x.exe", @"C:\Users\a\Documents\report.docx", FileInterest.Document)]
    [InlineData(@"C:\Users\a\Downloads\x.exe", @"C:\Users\a\Downloads\report.docx", FileInterest.Document)]
    [InlineData(@"D:\tools\x.exe", @"D:\tools\help\readme.txt", FileInterest.None)]
    [InlineData(@"D:\tools\x.exe", @"D:\code\node_modules\p\license.txt", FileInterest.None)]
    [InlineData(@"D:\tools\x.exe", @"C:\Users\a\AppData\Local\app\log.txt", FileInterest.None)]
    [InlineData(@"D:\tools\x.exe", @"C:\Users\a\Videos\film.mp4", FileInterest.None)]
    [InlineData(@"D:\tools\x.exe", @"C:\Users\a\AppData\Local\Google\Chrome\User Data\Default\Login Data", FileInterest.Secret)]
    [InlineData(@"D:\tools\x.exe", @"C:\Users\a\AppData\Roaming\Mozilla\Firefox\Profiles\p\key4.db", FileInterest.Secret)]
    [InlineData(@"C:\p\chrome.exe", @"C:\Users\a\AppData\Local\Google\Chrome\User Data\Default\Login Data", FileInterest.None)]
    [InlineData(@"C:\p\chrome.exe", @"C:\Users\a\AppData\Local\Microsoft\Edge\User Data\Default\Network\Cookies", FileInterest.Secret)]
    [InlineData(@"C:\p\chat.exe", @"C:\Users\a\AppData\Roaming\chat\Cookies", FileInterest.None)]
    public void FilesAreClassifiedByPath(string program, string file, FileInterest expected) =>
        Assert.Equal(expected, DocumentRules.Classify(program, file));
}

public sealed class UploadAnalysisTests
{
    private static readonly DateTimeOffset T0 = new(2026, 12, 25, 12, 0, 0, TimeSpan.Zero);
    private readonly UploadAnalysis analysis = new(p => new(Path.GetFileName(p), "", Trusted: !p.Contains("odd")));

    private void ReadDocuments(string program, int count, DateTimeOffset time)
    {
        for (var i = 0; i < count; i++) analysis.Read(program, $@"C:\Users\a\Documents\{i}.docx", time);
    }

    [Fact]
    public void UnsignedProgramThatReadsManyDocumentsAndSendsDataIsAWarning()
    {
        ReadDocuments(@"D:\odd.exe", 8, T0);
        Assert.Empty(analysis.Evaluate(T0));                                // nothing sent yet
        analysis.Sent(@"D:\ODD.exe", 60_000, T0.AddSeconds(40));
        var finding = Assert.Single(analysis.Evaluate(T0.AddSeconds(41)));
        Assert.Equal((PrivacyLevel.Warning, 8, 60_000L), (finding.Level, finding.Documents, finding.Sent));
        Assert.Empty(analysis.Evaluate(T0.AddSeconds(42)));                 // reported once
    }

    [Fact]
    public void SignedProgramIsOnlyANotice()
    {
        ReadDocuments(@"C:\sync.exe", 50, T0);
        analysis.Sent(@"C:\sync.exe", 5_000_000, T0);
        Assert.Equal(PrivacyLevel.Notice, Assert.Single(analysis.Evaluate(T0)).Level);
    }

    [Fact]
    public void ASignedScriptHostIsNotTrusted()
    {
        ReadDocuments(@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", 5, T0);
        analysis.Sent(@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe", 30_000, T0);
        Assert.Equal(PrivacyLevel.Warning, Assert.Single(analysis.Evaluate(T0)).Level);
    }

    [Fact]
    public void ReadingBrowserPasswordsIsReportedEvenWithoutAnUpload()
    {
        analysis.Read(@"D:\odd.exe", @"C:\Users\a\AppData\Local\Google\Chrome\User Data\Default\Login Data", T0);
        var finding = Assert.Single(analysis.Evaluate(T0));
        Assert.True(finding is { Secrets: true, Level: PrivacyLevel.Warning });
    }

    [Fact]
    public void DataSentBeforeOrLongAfterReadingDoesNotCount()
    {
        analysis.Sent(@"D:\odd.exe", 9_000_000, T0.AddMinutes(-1));
        ReadDocuments(@"D:\odd.exe", 9, T0);
        Assert.Empty(analysis.Evaluate(T0));
        analysis.Sent(@"D:\odd.exe", 9_000_000, T0.AddMinutes(11));
        Assert.Empty(analysis.Evaluate(T0.AddMinutes(11)));
    }

    /// <summary>Open files are looked at again and again. What was sent since the first look counts, not since the last.</summary>
    [Fact]
    public void DocumentsThatStayOpenCountFromTheFirstLook()
    {
        for (var second = 0; second < 30; second++)
        {
            ReadDocuments(@"D:\odd.exe", 6, T0.AddSeconds(second));
            analysis.Sent(@"D:\odd.exe", 1000, T0.AddSeconds(second));
        }
        Assert.Equal((PrivacyLevel.Warning, 30_000L), Assert.Single(analysis.Evaluate(T0.AddSeconds(30))) is var f ? (f.Level, f.Sent) : default);
    }

    /// <summary>A look can take seconds on a busy computer. Data counted before the documents were noticed may still be theirs.</summary>
    [Fact]
    public void DocumentsCountFromTheLookBeforeTheyWereNoticed()
    {
        analysis.Sent(@"D:\odd.exe", 10, T0.AddSeconds(-20));
        analysis.Sent(@"D:\odd.exe", 1, T0.AddSeconds(3));
        analysis.Sent(@"D:\odd.exe", 300_000, T0.AddSeconds(6));
        for (var i = 0; i < 6; i++) analysis.Read(@"D:\odd.exe", $@"C:\Users\a\Documents\{i}.docx", T0.AddSeconds(8), since: T0.AddSeconds(4));
        Assert.Equal(300_001, Assert.Single(analysis.Evaluate(T0.AddSeconds(8))).Sent);
    }

    /// <summary>Opening a connection counts as one byte, often just before the documents are seen.</summary>
    [Fact]
    public void DataSentRightAfterReadingIsNotAddedToWhatWasSentBefore()
    {
        analysis.Sent(@"D:\odd.exe", 1, T0);
        ReadDocuments(@"D:\odd.exe", 6, T0.AddSeconds(1));
        analysis.Sent(@"D:\odd.exe", 60_000, T0.AddSeconds(2));
        Assert.Equal(60_000, Assert.Single(analysis.Evaluate(T0.AddSeconds(2))).Sent);
    }

    [Fact]
    public void CountersOnlyGiveWhatWasAdded() =>
        Assert.Equal(new() { ["a"] = 5, ["new"] = 7 }, UploadCounter.Difference(new() { ["a"] = 10, ["same"] = 3, ["reset"] = 9 },
            new() { ["a"] = 15, ["same"] = 3, ["reset"] = 1, ["new"] = 7 }));
}

public sealed class OpenFileTests : IDisposable
{
    private readonly Sandbox box = new();
    public void Dispose() => box.Dispose();

    [Fact]
    public void FilesOpenForReadingInAnotherProgramAreListed()
    {
        var path = box.Write("보고서 1.docx", "x");
        // cmd opens the file and holds it while findstr waits for us to read its output. Given the name itself, findstr
        // could not open it on a Windows whose code page lacks these letters.
        File.WriteAllText(path, string.Concat(Enumerable.Repeat("line of text\r\n", 50000)));
        using var reader = Process.Start(new ProcessStartInfo("cmd.exe", $"/d /q /s /c \"findstr text < \"{path}\"\"") { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true })!;
        try
        {
            var files = new List<string>();
            var seen = SpinWait.SpinUntil(() => (files = OpenFiles.Of(reader.Id)).Contains(path, StringComparer.OrdinalIgnoreCase), 5000);
            Assert.True(seen, $"wanted {path}; exited: {reader.HasExited}; saw: {string.Join(" | ", files)}; own: {string.Join(" | ", OpenFiles.Of(Environment.ProcessId).Take(5))}");
        }
        finally { reader.Kill(entireProcessTree: true); }
    }

    [Fact]
    public void FilesOpenForWritingOnlyAreNot()
    {
        using var written = new FileStream(Path.Combine(box.Files, "out.txt"), FileMode.Create, FileAccess.Write, FileShare.ReadWrite);
        using var read = new FileStream(box.Write("in.txt", "x"), FileMode.Open, FileAccess.Read);
        var files = OpenFiles.Of(Environment.ProcessId);
        Assert.Contains(read.Name, files, StringComparer.OrdinalIgnoreCase);
        Assert.DoesNotContain(written.Name, files, StringComparer.OrdinalIgnoreCase);
    }

    [Fact]
    public void ProcessThatIsGoneGivesNothing() => Assert.Empty(OpenFiles.Of(int.MaxValue - 3));
}

public sealed class FileTraceTests : IDisposable
{
    private readonly Sandbox box = new();
    public void Dispose() => box.Dispose();

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    public void OpenAndReadEventsAreDecoded(int version)
    {
        var opened = new byte[256];
        BinaryPrimitives.WriteUInt64LittleEndian(opened.AsSpan(version == 0 ? 16 : 8), 0xABCD);
        Encoding.Unicode.GetBytes("\\Device\\X\\報告.pdf\0", opened.AsSpan(version == 0 ? 36 : 32));
        Assert.Equal((0xABCDUL, "\\Device\\X\\報告.pdf"), TraceEvents.Opened(version, opened));
        opened[version == 0 ? 24 : 20] = 1;                                 // a folder
        Assert.Null(TraceEvents.Opened(version, opened));
        Assert.Null(TraceEvents.Opened(version, opened.AsSpan(0, 20)));

        var read = new byte[52];
        BinaryPrimitives.WriteUInt64LittleEndian(read.AsSpan(version == 0 ? 24 : 16), 0xABCD);
        Assert.Equal(0xABCDUL, TraceEvents.Read(version, read));
        Assert.Null(TraceEvents.Read(version, read.AsSpan(0, 12)));
    }

    [Theory]
    [InlineData(10, "192.0.2.7", true)]
    [InlineData(42, "127.0.0.1", false)]
    [InlineData(26, "2001:db8::1", true)]
    [InlineData(58, "::1", false)]
    [InlineData(11, "192.0.2.7", false)]                                    // received, not sent
    public void SentEventsAreDecodedWithoutLocalTraffic(int id, string address, bool counted)
    {
        var data = new byte[48];
        BinaryPrimitives.WriteInt32LittleEndian(data, 77);
        BinaryPrimitives.WriteInt32LittleEndian(data.AsSpan(4), 1500);
        IPAddress.Parse(address).GetAddressBytes().CopyTo(data, 8);
        Assert.Equal(counted ? (77, 1500u) : null, TraceEvents.Sent(id, data));
    }

    /// <summary>
    /// findstr maps a file it is given by name into memory, which causes no read event once the file is cached.
    /// From standard input it reads normally. The real trace needs administrator rights, which the CI runner has.
    /// </summary>
    [Fact]
    public void RealTraceSeesReadsAndUploadsOfAnotherProgram()
    {
        var path = box.Write("contract.docx", new string('x', 5000));
        var reads = new ConcurrentBag<string>();
        long sent = 0;
        using var trace = FileTrace.Start(p => p.EndsWith(".docx", StringComparison.OrdinalIgnoreCase), (_, file) => reads.Add(file),
            (id, bytes) => { if (id == Environment.ProcessId) Interlocked.Add(ref sent, bytes); }, _ => { });
        if (!Environment.IsPrivilegedProcess)
        {
            Assert.Null(Environment.GetEnvironmentVariable("GITHUB_ACTIONS"));       // there it must really run
            Assert.Null(trace);
            return;
        }
        Assert.NotNull(trace);
        using var udp = new UdpClient();
        var seen = SpinWait.SpinUntil(() =>
        {
            using (var p = Process.Start(new ProcessStartInfo("cmd.exe", $"/d /q /s /c \"findstr zzz < \"{path}\"\"") { UseShellExecute = false, CreateNoWindow = true })!) p.WaitForExit();
            udp.Send(new byte[1000], new IPEndPoint(IPAddress.Parse("192.0.2.1"), 9));      // a documentation address: goes nowhere
            Thread.Sleep(500);
            return reads.Contains(path, StringComparer.OrdinalIgnoreCase) && Interlocked.Read(ref sent) >= 1000;
        }, 20000);
        Assert.True(seen, $"reads: {string.Join(", ", reads)}; sent: {sent}");
    }
}
