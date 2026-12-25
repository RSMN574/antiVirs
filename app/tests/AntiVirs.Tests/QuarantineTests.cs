using System.Security.Cryptography;
using AntiVirs.Core.Quarantine;
using AntiVirs.Core.Scanning;

namespace AntiVirs.Tests;

public sealed class QuarantineTests : IDisposable
{
    private readonly Sandbox box = new();
    private readonly QuarantineStore store;
    public QuarantineTests() => store = new QuarantineStore(box.Data, box.Allowed);
    public void Dispose() => box.Dispose();

    private static Detection Found(string path, string? inner = null) =>
        new(path, inner, Sandbox.Hash(File.ReadAllBytes(path)), 0, Verdict.Suspicious, "Test", "test", 60, ["r"], "");

    [Fact]
    public void RoundTripKeepsContentTimesAndOrigin()
    {
        var body = RandomNumberGenerator.GetBytes(3 * (1 << 20) + 17);
        var path = box.Write("x.exe", body);
        File.WriteAllText(path + ":Zone.Identifier", "[ZoneTransfer]\r\nZoneId=3\r\n");
        var time = new DateTime(2024, 5, 6, 7, 8, 9, DateTimeKind.Utc);
        File.SetLastWriteTimeUtc(path, time);

        var result = store.Add(Found(path));
        Assert.Equal(QuarantineStatus.Done, result.Status);
        Assert.False(File.Exists(path));
        var container = Directory.GetFiles(box.Data.QuarantineDirectory, "*.avq").Single();
        Assert.False(File.ReadAllBytes(container).AsSpan().IndexOf(body.AsSpan(0, 64)) >= 0);

        Assert.True(store.Restore(result.Item!.Id).Ok);
        Assert.Equal(body, File.ReadAllBytes(path));
        Assert.Equal(time, File.GetLastWriteTimeUtc(path));
        Assert.Contains("ZoneId=3", File.ReadAllText(path + ":Zone.Identifier"));
        Assert.True(box.Allowed.Contains(Sandbox.Hash(body)));
        Assert.Empty(store.Items());
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(1 << 20)]
    [InlineData((1 << 20) + 1)]
    public void ContainerHandlesEdgeSizes(int size)
    {
        var body = RandomNumberGenerator.GetBytes(size);
        var key = RandomNumberGenerator.GetBytes(32);
        using MemoryStream sealed_ = new(), back = new();
        var hash = QuarantineStore.Encrypt(new MemoryStream(body), sealed_, key);
        sealed_.Position = 0;
        Assert.Equal(hash, QuarantineStore.Decrypt(sealed_, back, key));
        Assert.Equal(body, back.ToArray());
    }

    [Fact]
    public void DamagedContainerIsNotRestored()
    {
        var path = box.Write("x.exe", RandomNumberGenerator.GetBytes(5000));
        var id = store.Add(Found(path)).Item!.Id;
        var container = Path.Combine(box.Data.QuarantineDirectory, id + ".avq");
        var bytes = File.ReadAllBytes(container);
        bytes[2000] ^= 1;
        File.WriteAllBytes(container, bytes);
        Assert.False(store.Restore(id).Ok);
        Assert.False(File.Exists(path));
        Assert.Empty(Directory.GetFiles(box.Files));        // no half-restored leftovers
        Assert.Single(store.Items());
    }

    [Fact]
    public void RestoreNeverOverwrites()
    {
        var path = box.Write("x.exe", "old");
        var id = store.Add(Found(path)).Item!.Id;
        File.WriteAllText(path, "new");
        Assert.False(store.Restore(id).Ok);
        Assert.Equal("new", File.ReadAllText(path));
        Assert.Single(store.Items());
    }

    [Fact]
    public void ChangedFileIsLeftAlone()
    {
        var path = box.Write("x.exe", "old");
        var detection = Found(path);
        File.WriteAllText(path, "changed");
        Assert.Equal(QuarantineStatus.Changed, store.Add(detection).Status);
        Assert.Equal("changed", File.ReadAllText(path));
        Assert.Empty(store.Items());
    }

    [Fact]
    public void FileInUseIsReportedAndKept()
    {
        var path = box.Write("x.exe", "busy");
        var detection = Found(path);
        using (new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
        {
            var result = store.Add(detection);
            Assert.Equal(QuarantineStatus.InUse, result.Status);
            Assert.Contains(result.Users!, u => u.ProcessId == Environment.ProcessId);
            Assert.False(FileUsers.Stop(result.Users!));    // never ends itself
        }
        Assert.Equal("busy", File.ReadAllText(path));
        Assert.DoesNotContain(Directory.GetFiles(box.Data.Root, "*", SearchOption.AllDirectories), f => f.EndsWith(".avq"));
    }

    [Fact]
    public void RunningProgramIsReportedAndCanBeStoppedFirst()
    {
        // A copy of cmd.exe with one byte added is no longer a Microsoft file, but still runs and waits for input.
        var path = Path.Combine(box.Files, "running.exe");
        File.WriteAllBytes(path, [.. File.ReadAllBytes(Path.Combine(Environment.SystemDirectory, "cmd.exe")), 0]);
        using var process = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(path, "/d /q /k")
        {
            UseShellExecute = false, CreateNoWindow = true, RedirectStandardInput = true, RedirectStandardOutput = true,
        })!;
        try
        {
            var result = store.Add(Found(path));
            Assert.Equal(QuarantineStatus.InUse, result.Status);
            // Another scanner on the PC may be reading the new file at the same time. Never stop that one.
            var user = Assert.Single(result.Users!, u => u.ProcessId == process.Id);
            Assert.Equal((process.Id, "running.exe", false), (user.ProcessId, user.Name, user.IsWindows));
            Assert.True(File.Exists(path));
            Assert.Empty(store.Items());

            Assert.True(FileUsers.Stop([user]));
            Assert.True(SpinWait.SpinUntil(() => store.Add(Found(path)).Status == QuarantineStatus.Done, 5000));
            Assert.False(File.Exists(path));
        }
        finally { if (!process.HasExited) process.Kill(); }
    }

    [Fact]
    public void WindowsAndMicrosoftFilesAreRefused()
    {
        var notepad = Path.Combine(Environment.SystemDirectory, "notepad.exe");
        Assert.NotEqual(QuarantineStatus.Done, store.Add(Found(notepad)).Status);
        var copy = Path.Combine(box.Files, "copy.dll");
        File.Copy(typeof(object).Assembly.Location, copy);
        Assert.Equal(QuarantineStatus.Protected, store.Add(Found(copy)).Status);
        Assert.True(File.Exists(notepad) && File.Exists(copy));
    }

    [Fact]
    public void ReadOnlyAndLongPathsWork()
    {
        var path = box.Write("ro.exe", "x");
        File.SetAttributes(path, FileAttributes.ReadOnly);
        Assert.Equal(QuarantineStatus.Done, store.Add(Found(path)).Status);
        var deep = box.Write(string.Join('\\', Enumerable.Repeat(new string('d', 60), 5)) + "\\x.exe", "x");
        Assert.True(deep.Length > 260);
        Assert.Equal(QuarantineStatus.Done, store.Add(Found(deep)).Status);
        Assert.False(File.Exists(deep));
    }

    [Fact]
    public void MissingFileIsReported() => Assert.Equal(QuarantineStatus.Missing,
        store.Add(new Detection(Path.Combine(box.Files, "gone.exe"), null, "", 0, Verdict.Malicious, "", "", 100, [], "")).Status);

    [Fact]
    public void DeleteForeverRejectsPaths() => Assert.Throws<ArgumentException>(() => store.DeleteForever(@"..\settings"));
}
