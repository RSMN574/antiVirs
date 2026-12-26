using System.Collections.Concurrent;
using AntiVirs.Core.Scanning;
using AntiVirs.Core.Storage;

namespace AntiVirs.Core.Monitoring;

/// <summary>Reports files shortly after they stop changing.</summary>
public sealed class FileMonitor : IDisposable
{
    private const int MaxPending = 5000;
    private static readonly TimeSpan Settle = TimeSpan.FromMilliseconds(800), GiveUp = TimeSpan.FromMinutes(10);
    private static readonly HashSet<string> Partial = new(StringComparer.OrdinalIgnoreCase) { ".crdownload", ".part", ".partial", ".download", ".opdownload" };

    private sealed record Pending(DateTime Due, DateTime First);

    private readonly ConcurrentDictionary<string, Pending> pending = new(PathRules.Comparer);
    private readonly List<FileSystemWatcher> watchers = [];
    private readonly CancellationTokenSource stop = new();
    private readonly Action<string> ready;
    private readonly Action<string> log;
    private readonly Task loop;

    public FileMonitor(IEnumerable<string> folders, Action<string> ready, Action<string> log)
    {
        this.ready = ready;
        this.log = log;
        foreach (var folder in folders.Distinct(PathRules.Comparer))
        {
            try
            {
                var watcher = new FileSystemWatcher(folder)
                {
                    IncludeSubdirectories = true,
                    InternalBufferSize = 65536,
                    NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.Size,
                };
                watcher.Created += (_, e) => Enqueue(e.FullPath);
                watcher.Changed += (_, e) => Enqueue(e.FullPath);
                watcher.Renamed += (_, e) => Enqueue(e.FullPath);
                watcher.Error += (_, e) => Recover(watcher, e.GetException());
                watcher.EnableRaisingEvents = true;
                watchers.Add(watcher);
            }
            catch (Exception e) when (e is ArgumentException or IOException)
            {
                log($"cannot watch {folder}: {e.Message}");
                if (SafeFile.IsWatchLimit(e)) Limited(folder);
            }
        }
        loop = Task.Run(Run);
    }

    public int FolderCount => watchers.Count;

    /// <summary>Folders that are not, or only partly, watched because the system has no watches left.</summary>
    public IReadOnlyCollection<string> Incomplete => (IReadOnlyCollection<string>)incomplete.Keys;
    private readonly ConcurrentDictionary<string, bool> incomplete = new(PathRules.Comparer);
    private void Limited(string folder) => incomplete[folder] = true;

    private void Enqueue(string path)
    {
        if (Partial.Contains(Path.GetExtension(path)) || pending.Count >= MaxPending) return;
        var now = DateTime.UtcNow;
        pending.AddOrUpdate(path, _ => new(now + Settle, now), (_, old) => new(now + Settle, old.First));
    }

    /// <summary>Too many changes at once lose events, so look at what changed recently instead.</summary>
    private void Recover(FileSystemWatcher watcher, Exception error)
    {
        // On Linux /tmp always holds private folders of other users. The rest is still watched, and starting again would only meet them again.
        if (error is UnauthorizedAccessException) return;
        log($"watcher {watcher.Path}: {error.Message}");
        if (SafeFile.IsWatchLimit(error)) { Limited(watcher.Path); return; }     // starting again would only fail again
        Task.Run(() =>
        {
            try
            {
                watcher.EnableRaisingEvents = false;
                watcher.EnableRaisingEvents = true;
                var since = DateTime.UtcNow.AddMinutes(-2);
                foreach (var path in ScanSession.Walk(watcher.Path, stop.Token))
                    if (FileKinds.MayMatter(path) && File.GetLastWriteTimeUtc(path) > since) Enqueue(path);
            }
            catch (Exception e) when (e is IOException or ObjectDisposedException or OperationCanceledException or UnauthorizedAccessException) { }
        });
    }

    private async Task Run()
    {
        try
        {
            while (true)
            {
                await Task.Delay(250, stop.Token);
                var now = DateTime.UtcNow;
                foreach (var (path, item) in pending)
                {
                    if (item.Due > now) continue;
                    if (SafeFile.IsBeingWritten(path) && now - item.First < GiveUp)
                    {
                        pending.TryUpdate(path, item with { Due = now + TimeSpan.FromSeconds(2) }, item);
                        continue;
                    }
                    if (!pending.TryRemove(new(path, item))) continue;      // changed again meanwhile
                    try { ready(path); }
                    catch (Exception e) when (e is not OperationCanceledException) { log($"scan {path}: {e.Message}"); }
                }
            }
        }
        catch (OperationCanceledException) { }
    }

    public void Dispose()
    {
        stop.Cancel();
        watchers.ForEach(w => w.Dispose());
        loop.Wait(2000);
        stop.Dispose();
    }
}
