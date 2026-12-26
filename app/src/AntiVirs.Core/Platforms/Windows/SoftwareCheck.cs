using AntiVirs.Core.Updates;

namespace AntiVirs.Core.Vulnerabilities;

/// <summary>Compares what is installed on this PC with the downloaded data.</summary>
public static class SoftwareCheck
{
    /// <summary>Null when no data has been downloaded yet.</summary>
    public static VulnerabilityReport? Run(FeedUpdater updater) => updater.LoadDatabase() is { } database
        ? VulnerabilityMatcher.Check(database, updater.LoadCatalog(), Inventory.Installed(), Inventory.Windows()) : null;
}
