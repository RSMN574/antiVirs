using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Serialization;

namespace AntiVirs.Core.Storage;

public sealed class Settings
{
    public const string DefaultFeedUrl = "https://raw.githubusercontent.com/RSMN574/antiVirs/feed/";

    public bool RealtimeProtection { get; set; } = true;
    public bool WatchProcesses { get; set; } = true;
    public bool WatchAutostart { get; set; } = true;
    public bool WatchSensors { get; set; } = true;
    public bool WatchUploads { get; set; } = true;
    public bool UseDefender { get; set; } = true;
    public bool AutoUpdate { get; set; } = true;
    public bool NotifyNewVulnerabilities { get; set; } = true;
    public string FeedUrl { get; set; } = DefaultFeedUrl;
    public List<string> ExcludedPaths { get; set; } = [];

    /// <summary>Programs the user does not want upload reports about.</summary>
    public List<string> TrustedUploaders { get; set; } = [];

    /// <summary>abuse.ch Auth-Key, encrypted with DPAPI for this Windows user.</summary>
    public string? ProtectedAbuseChKey { get; set; }

    [JsonIgnore]
    public bool HasAbuseChKey => !string.IsNullOrEmpty(ProtectedAbuseChKey);

    public void SetAbuseChKey(string? key) => ProtectedAbuseChKey = string.IsNullOrWhiteSpace(key)
        ? null
        : Convert.ToBase64String(ProtectedData.Protect(Encoding.UTF8.GetBytes(key.Trim()), null, DataProtectionScope.CurrentUser));

    public string? GetAbuseChKey()
    {
        if (!HasAbuseChKey) return null;
        try
        {
            return Encoding.UTF8.GetString(ProtectedData.Unprotect(Convert.FromBase64String(ProtectedAbuseChKey!), null, DataProtectionScope.CurrentUser));
        }
        catch (Exception e) when (e is CryptographicException or FormatException) { return null; }
    }

    public bool IsExcluded(string path) => ExcludedPaths.Any(root => PathRules.IsUnder(path, root));

    public static Settings Load(AppData data) => AppData.Load<Settings>(data.SettingsFile) ?? new Settings();

    public void Save(AppData data) => AppData.Save(data.SettingsFile, this);
}
