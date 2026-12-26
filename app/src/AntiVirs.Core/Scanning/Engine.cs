namespace AntiVirs.Core.Scanning;

/// <summary>Another antivirus engine that can judge a block of data.</summary>
public interface IContentEngine : IDisposable
{
    bool IsMalware(ReadOnlySpan<byte> data, string name);
}

public sealed record EngineStatus(bool Installed, bool? ProtectionHealthy, string SignatureVersion, DateTimeOffset? SignatureDate);

public sealed record EngineScan(bool Completed, IReadOnlyList<(string Path, string Threat)> Threats);
