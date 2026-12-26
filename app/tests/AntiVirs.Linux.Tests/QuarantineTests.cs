using System.Diagnostics;
using AntiVirs.Core.Quarantine;
using AntiVirs.Core.Scanning;
using AntiVirs.Core.Storage;

namespace AntiVirs.Tests;

public sealed class LinuxQuarantineTests : IDisposable
{
    private readonly Sandbox box = new();
    private readonly QuarantineStore store;
    public LinuxQuarantineTests() => store = new(box.Data, box.Allowed);
    public void Dispose() => box.Dispose();

    private static Detection Found(string path) => new(path, null, Sandbox.Hash(File.ReadAllBytes(path)), new FileInfo(path).Length, Verdict.Malicious, "Test", "test", 100, [], "");
    private static string Mode(string path) => Linux.Shell($"stat -c %a '{path}'");

    [Fact]
    public void FileGoesInAndComesBack()
    {
        var path = box.Executable("evil.sh", "#!/bin/sh\necho hi\n"u8.ToArray());
        Linux.Shell($"chmod 4754 '{path}' && touch -d '2024-05-06 07:08:09.123 UTC' '{path}'");
        var before = File.ReadAllBytes(path);
        var result = store.Add(Found(path));
        Assert.Equal((QuarantineStatus.Done, false), (result.Status, File.Exists(path)));
        Assert.Empty(Directory.EnumerateFileSystemEntries(box.Files));
        Assert.Equal("700", Mode(box.Data.QuarantineDirectory));
        Assert.All(Directory.EnumerateFiles(box.Data.QuarantineDirectory), f => Assert.Equal("600", Mode(f)));
        Assert.True(store.Restore(result.Item!.Id).Ok);
        Assert.Equal(before, File.ReadAllBytes(path));
        Assert.Equal("754", Mode(path));                                    // without setuid
        Assert.Equal(new DateTime(2024, 5, 6, 7, 8, 9, 123, DateTimeKind.Utc), File.GetLastWriteTimeUtc(path));
    }

    [Fact]
    public void PathSwappedForALinkIsRefused()
    {
        var path = box.Write("sub/evil.sh", "evil");
        var found = Found(path);
        var other = box.Write("precious.txt", "evil");                      // even with the same content
        File.Delete(path);
        File.CreateSymbolicLink(path, other);
        Assert.Equal(QuarantineStatus.Changed, store.Add(found).Status);
        Assert.Equal("evil", File.ReadAllText(other));
        Assert.NotNull(new FileInfo(path).LinkTarget);
    }

    [Fact]
    public void FileReplacedWhileItIsHeldStays()
    {
        var path = box.Write("evil.sh", "evil");
        using var held = HeldFile.Open(path, out _);
        File.Delete(path);
        File.WriteAllText(path, "new file");
        Assert.Equal(QuarantineStatus.Changed, held!.Remove()!.Status);
        Assert.Equal("new file", File.ReadAllText(path));
        Assert.Single(Directory.EnumerateFileSystemEntries(box.Files));
    }

    [Fact]
    public void FileChangedWhileItIsHeldStays()
    {
        var path = box.Write("evil.sh", "evil");
        using var held = HeldFile.Open(path, out _);
        File.AppendAllText(path, "more");
        Assert.Equal(QuarantineStatus.Changed, held!.Remove()!.Status);
        Assert.Equal("evilmore", File.ReadAllText(path));
    }

    [Theory]
    [InlineData("/usr/bin/sleep")]
    [InlineData("/etc/hostname")]
    public void SystemFilesAreRefused(string path)
    {
        Assert.Equal(QuarantineStatus.Protected, store.Add(new(path, null, "", 0, Verdict.Malicious, "Test", "test", 100, [], "")).Status);
        Assert.True(File.Exists(path));
    }

    [Fact]
    public void SystemFileBehindALinkedFolderIsRefused()
    {
        Directory.CreateSymbolicLink(Path.Combine(box.Files, "bin"), "/usr/bin");
        Assert.Equal(QuarantineStatus.Protected, store.Add(new(Path.Combine(box.Files, "bin", "sleep"), null, "", 0, Verdict.Malicious, "Test", "test", 100, [], "")).Status);
    }

    [Fact]
    public async Task RunningProgramIsStoppedOnlyAfterConsent()
    {
        // Not a copy of sleep: where one program provides all of coreutils, it does nothing under another name.
        var path = box.Executable("running", File.ReadAllBytes("/bin/bash"));
        using var process = Process.Start(new ProcessStartInfo(path, ["-c", "read x"]) { RedirectStandardInput = true })!;
        try
        {
            Assert.True(await Linux.Until(() => ScanTargets.ProcessPath(process.Id) == path));
            var result = store.Add(Found(path));
            Assert.Equal(QuarantineStatus.InUse, result.Status);
            var user = Assert.Single(result.Users!);
            Assert.Equal((process.Id, "running", false), (user.ProcessId, user.Name, user.IsSystem));
            Assert.False(process.HasExited);
            Assert.True(FileUsers.Stop([user]));
            Assert.Equal(QuarantineStatus.Done, store.Add(Found(path)).Status);
        }
        finally { if (!process.HasExited) process.Kill(); }
    }

    [Fact]
    public async Task RunningScriptIsNoticed()
    {
        var path = box.Write("loop.sh", "read x\nsleep 60\n");
        using var process = Process.Start(new ProcessStartInfo("/bin/sh", [path]) { RedirectStandardInput = true })!;
        try
        {
            Assert.True(await Linux.Until(() => ScanTargets.ScriptOf(process.Id, ScanTargets.ProcessPath(process.Id) ?? "") == path));
            Assert.Equal(process.Id, Assert.Single(store.Add(Found(path)).Users!).ProcessId);
        }
        finally { process.Kill(); }
    }

    [Fact]
    public void SettingsAreOnlyReadableByTheUser()
    {
        box.Settings.SetAbuseChKey("not a real key");
        box.Settings.Save(box.Data);
        Assert.Equal(("700", "600"), (Mode(box.Data.Root), Mode(box.Data.SettingsFile)));
        Assert.Equal("not a real key", Settings.Load(box.Data).GetAbuseChKey());
    }
}
