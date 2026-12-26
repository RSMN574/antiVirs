namespace AntiVirs.Core.Vulnerabilities;

public sealed record InstalledSoftware(string Name, string Version, string Publisher);

public sealed record WindowsVersion(string Key, string Label, string Build);
