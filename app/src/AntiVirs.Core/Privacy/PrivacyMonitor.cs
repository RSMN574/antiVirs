using System.Collections.Concurrent;
using System.Diagnostics;
using AntiVirs.Core.Scanning;
using AntiVirs.Core.Storage;

namespace AntiVirs.Core.Privacy;

public sealed record SensorAlert(SensorUse Use, ProgramTrust Trust, bool FirstTime);

/// <summary>
/// Watches who uses the camera, microphone, location and screen capture, and which programs read documents and
/// send data. It only reports. Without administrator rights open files are sampled, so a file that is read and
/// closed at once can be missed; with them every read is seen (<see cref="Precise"/>).
/// </summary>
public sealed class PrivacyMonitor(Settings settings, AppData data) : IDisposable
{
    private static readonly TimeSpan Rare = TimeSpan.FromSeconds(8);
    private readonly ConcurrentDictionary<string, (DateTime Modified, ProgramTrust Trust)> trust = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<int, string?> processes = new();
    private readonly HashSet<int> stuck = [];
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
        var signature = Authenticode.Check(program);
        var result = new ProgramTrust(ProgramNames.Of(program), signature.IsValid ? signature.Signer : "", signature.IsValid);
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
        known = new(known ?? [], StringComparer.OrdinalIgnoreCase);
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
                    first = false;
                }
                before = sensors = now;
                SensorsChanged?.Invoke();
            }
            await Task.Delay(2000, cancel);
        }
    }

    /// <summary>Uses that began since the last look. The first look only reports what is in use right now.</summary>
    internal static IEnumerable<SensorUse> Started(IReadOnlyList<SensorUse> before, IReadOnlyList<SensorUse> now, bool baseline)
    {
        var last = before.ToDictionary(u => u.Key, StringComparer.OrdinalIgnoreCase);
        return now.Where(u => baseline ? u.InUse : !last.TryGetValue(u.Key, out var old) || u.Started > old.Started);
    }

    private async Task WatchUploads(CancellationToken cancel)
    {
        var analysis = new UploadAnalysis(TrustOf);
        var counter = new UploadCounter();
        var rare = new Dictionary<int, DateTime>();
        var nextCount = DateTime.MinValue;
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
                        await Sample(analysis, rare, cancel);
                        if (DateTime.UtcNow >= nextCount)
                        {
                            nextCount = DateTime.UtcNow.AddSeconds(10);
                            try { foreach (var (program, bytes) in await counter.NextAsync()) analysis.Sent(program, bytes, DateTimeOffset.Now); }
                            catch (Exception e) when (e is System.Runtime.InteropServices.COMException or UnauthorizedAccessException) { data.Log("upload counter: " + e.Message); nextCount = DateTime.UtcNow.AddMinutes(10); }
                        }
                    }
                    foreach (var finding in analysis.Evaluate(DateTimeOffset.Now))
                        if (!settings.TrustedUploaders.Contains(finding.Program, StringComparer.OrdinalIgnoreCase)) UploadFound?.Invoke(finding);
                    Forget();
                }
                else { trace?.Dispose(); trace = null; }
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
        i > 4 && i != Environment.ProcessId && ScanTargets.ProcessPath(i) is { } program
        && (!PathRules.IsWindowsPath(program) || DocumentRules.IsScriptHost(program)) ? program : null);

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

    /// <summary>
    /// Look at the files that programs hold open: every second for unsigned programs and script hosts, less often for
    /// the rest.
    /// </summary>
    private async Task Sample(UploadAnalysis analysis, Dictionary<int, DateTime> rare, CancellationToken cancel)
    {
        var now = DateTime.UtcNow;
        var due = new List<(int Id, string Program)>();
        var ids = Ids().ToHashSet();
        foreach (var id in processes.Keys.Where(i => !ids.Contains(i))) processes.TryRemove(id, out _);
        foreach (var id in rare.Keys.Where(i => !ids.Contains(i)).ToList()) rare.Remove(id);
        foreach (var id in ids)
        {
            if (stuck.Contains(id) || Program(id) is not { } program) continue;
            if (!DocumentRules.IsScriptHost(program) && TrustOf(program).Trusted)
            {
                if (rare.TryGetValue(id, out var next) && next > now) continue;
                rare[id] = now + Rare + TimeSpan.FromMilliseconds(id % 4000);       // spread the work
            }
            due.Add((id, program));
        }

        var current = 0;
        var work = Task.Factory.StartNew(() =>
        {
            foreach (var (id, program) in due)
            {
                Volatile.Write(ref current, id);
                foreach (var file in OpenFiles.Of(id)) analysis.Read(program, file, DateTimeOffset.Now);
            }
        }, cancel, TaskCreationOptions.LongRunning, TaskScheduler.Default);
        if (await Task.WhenAny(work, Task.Delay(10000, cancel)) != work)
        {
            cancel.ThrowIfCancellationRequested();
            stuck.Add(Volatile.Read(ref current));                          // a driver that does not answer; leave it alone
            data.Log($"open files: process {current} does not answer");
        }
    }

    public void Dispose() => Stop();
}
