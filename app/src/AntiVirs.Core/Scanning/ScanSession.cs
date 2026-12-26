using System.Collections.Concurrent;
using System.Diagnostics;
using System.IO.Enumeration;
using AntiVirs.Core.Storage;

namespace AntiVirs.Core.Scanning;

public enum ScanMode { Quick, Full, Custom }

public sealed record ScanProgress(string Stage, long Seen, long Checked, int Skipped, int Found, string Current);

public sealed record ScanSummary(
    ScanMode Mode, DateTimeOffset Started, TimeSpan Duration, long Seen, long Checked,
    IReadOnlyList<Detection> Detections, IReadOnlyDictionary<string, int> Skipped, bool Cancelled, string EngineNote);

/// <summary>Walks folders and scans the files in parallel.</summary>
public sealed class ScanSession(FileScanner scanner, Settings settings)
{
    private readonly ConcurrentDictionary<string, int> skipped = new();
    private readonly ConcurrentDictionary<string, Detection> found = new(PathRules.Comparer);
    private long seen, examined;
    private int skippedCount;
    private string current = "", stage = "掃描檔案";

    public event Action<Detection>? Detected;

    public ScanProgress Progress => new(stage, Interlocked.Read(ref seen), Interlocked.Read(ref examined), skippedCount, found.Count, current);

    public Task<ScanSummary> RunAsync(ScanMode mode, IEnumerable<string>? custom = null, CancellationToken cancel = default) =>
        Task.Run(() => Run(mode, custom, cancel), CancellationToken.None);

    private async Task<ScanSummary> Run(ScanMode mode, IEnumerable<string>? custom, CancellationToken cancel)
    {
        var started = DateTimeOffset.Now;
        var clock = Stopwatch.StartNew();
        var (folders, files) = mode switch
        {
            ScanMode.Quick => ScanTargets.Quick(),
            ScanMode.Full => (ScanTargets.FixedDrives(), []),
            _ => ([.. (custom ?? []).Where(Directory.Exists)], (IReadOnlyList<string>)[.. (custom ?? []).Where(File.Exists)]),
        };
        var note = "";
        var cancelled = false;
        try
        {
            var options = new ParallelOptions
            {
                CancellationToken = cancel,
                MaxDegreeOfParallelism = Math.Clamp(Environment.ProcessorCount / 2, 1, 6),
            };
            var paths = files.Concat(folders.SelectMany(f => Walk(f, cancel)));
            Parallel.ForEach(Partitioner.Create(paths, EnumerablePartitionerOptions.NoBuffering), options, path =>
            {
                Interlocked.Increment(ref seen);
                current = path;
                Count(scanner.Scan(path, cancel));
            });
            if (settings.UseDefender && ExternalEngine.Available && mode != ScanMode.Full)
            {
                stage = $"{ExternalEngine.Name} 掃描";
                note = await RunEngine([.. folders, .. mode == ScanMode.Custom ? files : []], cancel);
            }
        }
        catch (OperationCanceledException) { cancelled = true; }
        return new ScanSummary(mode, started, clock.Elapsed, seen, examined,
            [.. found.Values.OrderByDescending(d => d.Verdict).ThenByDescending(d => d.Score)],
            new Dictionary<string, int>(skipped), cancelled, note);
    }

    private void Count(FileScanResult result)
    {
        switch (result.Outcome)
        {
            case FileOutcome.NotRelevant: return;
            case FileOutcome.Skipped:
                Interlocked.Increment(ref skippedCount);
                skipped.AddOrUpdate(result.SkipReason!.Split('：')[0], 1, (_, n) => n + 1);
                return;
            case FileOutcome.Detected: Report(result.Detection!); break;
        }
        Interlocked.Increment(ref examined);
    }

    private void Report(Detection detection)
    {
        if (found.TryAdd(detection.Path, detection)) Detected?.Invoke(detection);
    }

    private async Task<string> RunEngine(IReadOnlyList<string> targets, CancellationToken cancel)
    {
        var failures = 0;
        foreach (var target in targets)
        {
            current = target;
            var result = await ExternalEngine.ScanAsync(target, cancel);
            if (!result.Completed) failures++;
            foreach (var (path, threat) in result.Threats)
            {
                if (settings.IsExcluded(path)) continue;
                Report(new Detection(path, null, "", 0, Verdict.Malicious, threat, ExternalEngine.Name, 100, [$"{ExternalEngine.ShortName} 偵測到 {threat}"], ""));
            }
        }
        return failures == 0 ? $"{ExternalEngine.ShortName} 掃描已完成" : $"{ExternalEngine.ShortName} 有 {failures} 個位置未能完成掃描";
    }

    /// <summary>All files below a folder. Skips links and anything that cannot be opened.</summary>
    public static IEnumerable<string> Walk(string root, CancellationToken cancel = default)
    {
        var options = new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true, AttributesToSkip = 0 };
        return new FileSystemEnumerable<string>(root, (ref FileSystemEntry e) => e.ToFullPath(), options)
        {
            ShouldIncludePredicate = (ref FileSystemEntry e) => !e.IsDirectory && ScanTargets.Include(ref e),
            ShouldRecursePredicate = (ref FileSystemEntry e) =>
            {
                cancel.ThrowIfCancellationRequested();
                return ScanTargets.Enter(ref e);
            },
        };
    }
}
