namespace AntiVirs.Core.Privacy;

/// <summary>Seeing every read as it happens needs administrator rights on Linux, which this app does not ask for.</summary>
public sealed class FileTrace : IDisposable
{
    private FileTrace() { }
    public static FileTrace? Start(Func<string, bool> wanted, Action<int, string> read, Action<int, long> sent, Action<string> log) => null;
    public void Dispose() { }
}
