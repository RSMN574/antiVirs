using System.Collections.Concurrent;
using System.Diagnostics;
using AntiVirs.Core.Scanning;
using AntiVirs.Core.Storage;

namespace AntiVirs.Core.Monitoring;

/// <summary>
/// Resident monitoring: new files, new processes and new autostart entries. It reports; it never removes anything.
/// User-mode only, so a program is seen just after it starts, not before.
/// </summary>
public sealed class ProtectionService(FileScanner scanner, Settings settings, AppData data) : IDisposable
{
    private readonly ConcurrentDictionary<string, (long Size, DateTime Modified)> clean = new(PathRules.Comparer);
    private readonly ConcurrentDictionary<string, string> reported = new(PathRules.Comparer);
    private readonly Lock gate = new();
    private FileMonitor? files;
    private CancellationTokenSource? stop;
    private long scanned;

    public event Action<Detection>? ThreatFound;
    public event Action<AutostartEntry, SignatureInfo>? AutostartAdded;

    public bool Running { get { lock (gate) return stop is not null; } }
    public long Scanned => Interlocked.Read(ref scanned);
    public IReadOnlyList<string> Folders { get; private set; } = [];
    /// <summary>Folders the system could not watch completely.</summary>
    public IReadOnlyCollection<string> Incomplete { get { lock (gate) return files?.Incomplete ?? []; } }

    public void Start(IReadOnlyList<string>? folders = null)
    {
        lock (gate)
        {
            if (stop is not null) return;
            stop = new CancellationTokenSource();
            Folders = folders ?? ScanTargets.UserFolders;
            files = new FileMonitor(Folders, CheckFile, data.Log);
            var token = stop.Token;
            _ = Task.Run(() => WatchProcesses(token), token);
            _ = Task.Run(() => WatchAutostart(token), token);
        }
    }

    public void Stop()
    {
        lock (gate)
        {
            stop?.Cancel();
            stop = null;
            files?.Dispose();
            files = null;
        }
    }

    /// <summary>New rules or hashes: files judged clean before must be looked at again.</summary>
    public void ForgetResults() => clean.Clear();

    private void CheckFile(string path)
    {
        (long, DateTime) stamp;
        try
        {
            var info = new FileInfo(path);
            if (!info.Exists) return;
            stamp = (info.Length, info.LastWriteTimeUtc);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException) { return; }
        if (clean.TryGetValue(path, out var known) && known == stamp) return;
        var result = scanner.Scan(path);
        if (result.Outcome is FileOutcome.NotRelevant) return;
        Interlocked.Increment(ref scanned);
        if (result.Detection is { } detection)
        {
            // Report a file once for each version of its content.
            if (reported.TryGetValue(path, out var hash) && hash == detection.Sha256) return;
            reported[path] = detection.Sha256;
            ThreatFound?.Invoke(detection);
        }
        else if (result.Outcome is FileOutcome.Clean or FileOutcome.Allowed)
        {
            if (clean.Count > 20000) clean.Clear();
            clean[path] = stamp;
        }
    }

    private async Task WatchProcesses(CancellationToken cancel)
    {
        var known = ProcessIds();
        try
        {
            while (true)
            {
                await Task.Delay(1000, cancel);
                if (!settings.WatchProcesses) continue;
                var current = ProcessIds();
                foreach (var id in current.Except(known))
                    if (ScanTargets.ProcessPath(id) is { } path) CheckFile(path);
                known = current;
            }
        }
        catch (OperationCanceledException) { }
    }

    private static HashSet<int> ProcessIds()
    {
        var ids = new HashSet<int>();
        foreach (var process in Process.GetProcesses()) using (process) ids.Add(process.Id);
        return ids;
    }

    private async Task WatchAutostart(CancellationToken cancel)
    {
        var known = ScanTargets.Autostart().ToHashSet();
        try
        {
            while (true)
            {
                await Task.Delay(5000, cancel);
                var current = ScanTargets.Autostart().ToHashSet();
                foreach (var entry in current.Except(known))
                {
                    if (!settings.WatchAutostart) continue;
                    if (entry.Program is { } program) CheckFile(program);
                    AutostartAdded?.Invoke(entry, entry.Program is { } p ? FileTrust.Check(p) : SignatureInfo.Unknown);
                }
                known = current;
            }
        }
        catch (OperationCanceledException) { }
    }

    public void Dispose() => Stop();
}
