namespace AntiVirs.Core.Scanning;

public enum Verdict { Suspicious, Malicious }

/// <summary>One reason a file looks wrong. Signals in the same group count as one piece of evidence.</summary>
public sealed record Signal(string Group, int Score, string Reason);

public sealed record Detection(
    string Path,
    string? InnerPath,
    string Sha256,
    long Size,
    Verdict Verdict,
    string Name,
    string Source,
    int Score,
    IReadOnlyList<string> Reasons,
    string Signer)
{
    public string DisplayPath => InnerPath is null ? Path : $"{Path} › {InnerPath}";
}

public enum FileOutcome { Clean, Allowed, NotRelevant, Skipped, Detected }

public sealed record FileScanResult(FileOutcome Outcome, Detection? Detection = null, string? SkipReason = null)
{
    public static readonly FileScanResult Clean = new(FileOutcome.Clean);
    public static readonly FileScanResult Allowed = new(FileOutcome.Allowed);
    public static readonly FileScanResult NotRelevant = new(FileOutcome.NotRelevant);
    public static FileScanResult Skip(string reason) => new(FileOutcome.Skipped, null, reason);
    public static FileScanResult Hit(Detection detection) => new(FileOutcome.Detected, detection);
}
