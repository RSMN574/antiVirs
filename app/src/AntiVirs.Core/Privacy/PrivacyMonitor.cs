using System.Collections.Concurrent;
using System.Diagnostics;
using AntiVirs.Core.Scanning;
using AntiVirs.Core.Storage;

namespace AntiVirs.Core.Privacy;

public sealed record SensorAlert(SensorUse Use, ProgramTrust Trust, bool FirstTime);

/// <summary>
/// Watches who uses the camera, microphone, location and screen capture, and which programs read documents and
/// send data. It only reports. Without administrator rights open files are sampled, so a file that is read and
/// closed at once can be missed; with them reads are seen as they happen (<see cref="Precise"/>).
/// </summary>
public sealed class PrivacyMonitor(Settings settings, AppData data) : IDisposable
{
    /// <summary>A program that is slow to look at waits this many times as long until the next look.</summary>
    private const int CostFactor = 50;
    private readonly ConcurrentDictionary<string, (DateTime Modified, ProgramTrust Trust)> trust = new(PathRules.Comparer);
    private readonly ConcurrentDictionary<int, string?> processes = new();
    private readonly HashSet<int> stuck = [];
    private HashSet<int> known = [];
    private List<int> recent = [];
    private readonly Lock gate = new();
    private string KnownFile => Path.Combine(data.Root, "sensor-apps.json");
    private CancellationTokenSource? stop;
    private FileTrace? trace;
    private volatile IReadOnlyList<SensorUse> sensors = [];

    public event Action? SensorsChanged;
    public event Action<SensorAlert>? SensorStarted;
    public event Action<UploadFinding>? UploadFound;

    public IReadOnlyList<SensorUse> Sensors => sensors;
    public bool Precise => trace is not null;
    public bool Running { get { lock (gate) return stop is not null; } }

    public void Start()
    {
        lock (gate)
        {
            if (stop is not null) return;
            stop = new CancellationTokenSource();
            var token = stop.Token;
            _ = Guard(() => WatchSensors(token));
            _ = Guard(() => WatchUploads(token));
        }
    }

    public void Stop()
    {
        lock (gate)
        {
            stop?.Cancel();
            stop = null;
        }
    }

    private Task Guard(Func<Task> work) => Task.Run(async () =>
    {
        try { await work(); }
        catch (OperationCanceledException) { }
        catch (Exception e) { data.Log("privacy monitor: " + e); }
    });

    public ProgramTrust TrustOf(string program)
    {
        DateTime modified;
        try { modified = File.GetLastWriteTimeUtc(program); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException) { modified = default; }
        if (trust.TryGetValue(program, out var known) && known.Modified == modified) return known.Trust;
        var signature = FileTrust.Check(program);
        var result = new ProgramTrust(ProgramNames.Of(program), signature.IsTrusted ? signature.Signer : "", signature.IsTrusted);
        trust[program] = (modified, result);
        return result;
    }

    public ProgramTrust TrustOf(SensorUse use) =>
        use.Packaged ? trust.GetOrAdd(use.App, a => (default, new ProgramTrust(ProgramNames.OfPackage(a), "Store App", true))).Trust : TrustOf(use.App);

    private async Task WatchSensors(CancellationToken cancel)
    {
        // Everything Windows remembers from before is listed in the app, but is not news.
        var known = AppData.Load<HashSet<string>>(KnownFile);
        var first = known is null;
        known = new(known ?? [], PathRules.Comparer);
        IReadOnlyList<SensorUse> before = [];
        while (true)
        {
            var now = settings.WatchSensors ? SensorUsage.Read() : [];
            foreach (var use in Started(before, now, baseline: before.Count == 0))
            {
                var isNew = known.Add(use.Key);
                if (first || use.Sensor == Sensor.Contacts && !isNew) continue;
                SensorStarted?.Invoke(new(use, TrustOf(use), isNew));
            }
            if (!now.SequenceEqual(before))
            {
                if (now.Count > 0)
                {
                    known.UnionWith(now.Select(u => u.Key));
                    AppData.Save(KnownFile, known);
                }
                before = sensors = now;
                SensorsChanged?.Invoke();
            }
            first = false;                                                  // what begins from now on is news, also when nothing was in use yet
            await Task.Delay(2000, cancel);
        }
    }

    /// <summary>Uses that began since the last look. The first look only reports what is in use right now.</summary>
    internal static IEnumerable<SensorUse> Started(IReadOnlyList<SensorUse> before, IReadOnlyList<SensorUse> now, bool baseline)
    {
        var last = before.ToDictionary(u => u.Key, PathRules.Comparer);
        return now.Where(u => baseline ? u.InUse : !last.TryGetValue(u.Key, out var old) || u.Started > old.Started);
    }

    private async Task WatchUploads(CancellationToken cancel)
    {
        var analysis = new UploadAnalysis(TrustOf);
        var counter = new UploadCounter();
        var schedule = new Dictionary<int, Look>();
        var nextCount = DateTime.MinValue;
        var before = DateTimeOffset.Now;                                    // when the last look began
        async Task Count()
        {
            nextCount = DateTime.UtcNow.Add(UploadCounter.Interval);
            try { foreach (var (program, bytes) in await counter.NextAsync()) analysis.Sent(program, bytes, DateTimeOffset.Now); }
            catch (Exception e) when (e is System.Runtime.InteropServices.COMException or UnauthorizedAccessException) { data.Log("upload counter: " + e.Message); nextCount = DateTime.UtcNow.AddMinutes(10); }
        }
        try
        {
            while (true)
            {
                if (settings.WatchUploads)
                {
                    trace ??= FileTrace.Start(IsCandidate, (id, file) => { if (Program(id) is { } p) analysis.Read(p, file, DateTimeOffset.Now); },
                        (id, bytes) => { if (Program(id) is { } p) analysis.Sent(p, bytes, DateTimeOffset.Now); }, data.Log);
                    if (trace is null)
                    {
                        // The first look can take many seconds, and what is sent meanwhile is news. So count from before it.
                        if (nextCount == DateTime.MinValue) { before = DateTimeOffset.Now; await Count(); }
                        var began = DateTimeOffset.Now;
                        await Sample(analysis, schedule, before, cancel);
                        before = began;
                        if (DateTime.UtcNow >= nextCount) await Count();
                    }
                    foreach (var finding in analysis.Evaluate(DateTimeOffset.Now))
                        if (!settings.TrustedUploaders.Contains(finding.Program, PathRules.Comparer)) UploadFound?.Invoke(finding);
                    Forget();
                }
                else if (nextCount != DateTime.MinValue || trace is not null) { trace?.Dispose(); trace = null; counter = new(); nextCount = DateTime.MinValue; }
                await Task.Delay(1000, cancel);
            }
        }
        finally { trace?.Dispose(); trace = null; }
    }

    /// <summary>Cheap test before anything else is done with a path. Works on device paths too.</summary>
    internal static bool IsCandidate(string path) => DocumentRules.Classify("", path) != FileInterest.None;

    /// <summary>
    /// The program of a process, remembered because a short-lived process may be gone when its events arrive.
    /// Null for this app and for programs of Windows itself, except the ones that run scripts.
    /// </summary>
    private string? Program(int id) => processes.GetOrAdd(id, static i =>
        i > (OperatingSystem.IsWindows() ? 4 : 1) && i != Environment.ProcessId && ScanTargets.ProcessPath(i) is { } program
        && (!PathRules.IsSystemPath(program) || DocumentRules.IsScriptHost(program)) ? program : null);

    private void Forget()
    {
        if (processes.Count < 500) return;
        var alive = Ids().ToHashSet();
        foreach (var id in processes.Keys.Where(i => !alive.Contains(i))) processes.TryRemove(id, out _);
    }

    private static IEnumerable<int> Ids()
    {
        foreach (var process in Process.GetProcesses()) using (process) yield return process.Id;
    }

    private sealed class Look(string program, TimeSpan interval)
    {
        public string Program => program;
        public TimeSpan Interval => interval;
        public DateTime Next;
        public DateTimeOffset? Last;
    }

    /// <summary>
    /// Look at the files that programs hold open: every second for unsigned programs and script hosts, less often for
    /// the rest and for the few that are slow to look at.
    /// </summary>
    private async Task Sample(UploadAnalysis analysis, Dictionary<int, Look> schedule, DateTimeOffset before, CancellationToken cancel)
    {
        var now = DateTime.UtcNow;
        var ids = Ids().ToHashSet();
        foreach (var id in processes.Keys.Where(i => !ids.Contains(i))) processes.TryRemove(id, out _);
        foreach (var id in schedule.Keys.Where(i => !ids.Contains(i)).ToList()) schedule.Remove(id);
        // What was new at the last look may have been a shell about to become the program it starts. Ask once more.
        foreach (var id in recent)
        {
            schedule.Remove(id);
            processes.TryRemove(id, out _);
        }
        recent = [.. ids.Where(i => !known.Contains(i))];
        known = ids;
        foreach (var id in ids)
        {
            if (schedule.ContainsKey(id) || stuck.Contains(id) || Program(id) is not { } program) continue;
            var often = DocumentRules.IsScriptHost(program) || !TrustOf(program).Trusted;
            schedule[id] = new(program, often ? TimeSpan.Zero : TimeSpan.FromMilliseconds(8000 + id % 4000));      // spread the work
        }

        var due = schedule.Where(l => l.Value.Next <= now).Select(l => (l.Key, l.Value)).ToList();
        var current = 0;
        var work = Task.Factory.StartNew(() =>
        {
            foreach (var (id, look) in due)
            {
                Volatile.Write(ref current, id);
                var started = Stopwatch.GetTimestamp();
                var time = DateTimeOffset.Now;
                foreach (var file in OpenFiles.Of(id)) analysis.Read(look.Program, file, time, look.Last ?? before);
                look.Last = time;
                var cost = Stopwatch.GetElapsedTime(started);
                look.Next = DateTime.UtcNow + (cost.TotalMilliseconds > 10 ? look.Interval + cost * CostFactor : look.Interval);
            }
        }, cancel, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        if (await Task.WhenAny(work, Task.Delay(10000, cancel)) != work)
        {
            cancel.ThrowIfCancellationRequested();
            var id = Volatile.Read(ref current);                            // a driver that does not answer; leave it alone
            stuck.Add(id);
            schedule.Remove(id);
            data.Log($"open files: process {id} does not answer");
        }
    }

    public void Dispose() => Stop();
}
