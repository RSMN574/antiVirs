using AntiVirs.Core.Updates;

namespace AntiVirs.Core.Vulnerabilities;

/// <summary>Compares what is installed on this computer with the downloaded data.</summary>
public static class SoftwareCheck
{
    /// <summary>Null when no data has been downloaded yet.</summary>
    public static VulnerabilityReport? Run(FeedUpdater updater)
    {
        if (updater.Installed is not { } manifest) return null;
        var distribution = LinuxDistribution.Current;
        var installed = DebianPackage.Installed();
        VulnerabilityReport Unknown(string why) => new(DateTimeOffset.Now, installed.Count, 0, 0, null, [], [], why, Reliable: false);
        if (FeedLayout.Database is not { } name || !manifest.Files.ContainsKey(name))
            return Unknown($"還沒有 {distribution.Label} 的漏洞資料，所以無法判斷。目前支援 Ubuntu 與 Debian，以及以它們為基礎的系統。");
        if (installed.Count == 0) return Unknown("讀不到已安裝的套件，所以無法判斷。");
        var database = updater.LoadOr<LinuxVulnerabilities?>(name, b => LinuxVulnerabilities.Parse(new MemoryStream(b)), () => null);
        if (database is null) return Unknown("漏洞資料損壞，請重新更新。");
        var release = File.ReadAllText("/proc/sys/kernel/osrelease").Trim();
        return database.Check(installed, distribution, release, DateOnly.FromDateTime(DateTime.Today));
    }
}
