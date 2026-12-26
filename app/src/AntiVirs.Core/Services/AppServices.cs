using System.Collections.ObjectModel;
using System.ComponentModel;
using AntiVirs.Core.Monitoring;
using AntiVirs.Core.Privacy;
using AntiVirs.Core.Quarantine;
using AntiVirs.Core.Scanning;
using AntiVirs.Core.Storage;
using AntiVirs.Core.Updates;
using AntiVirs.Core.Vulnerabilities;

namespace AntiVirs.Core.Services;

public sealed record LastScan(ScanMode Mode, DateTimeOffset Finished, long Checked, int Found);

/// <summary>Owns everything that lives as long as the app. Change events are raised through <c>post</c>, on the UI thread.</summary>
public sealed class AppServices : INotifyPropertyChanged, IDisposable
{
    private readonly CancellationTokenSource closing = new();
    private readonly HttpClient http = FeedUpdater.CreateClient();
    private readonly SemaphoreSlim checking = new(1, 1);
    private readonly string pendingFile, lastScanFile, seenFile;

    /// <param name="post">Runs something on the UI thread.</param>
    public AppServices(Action<Action> post)
    {
        Data = AppData.Default();
        Settings = Settings.Load(Data);
        Allowed = new AllowList(Data);
        History = new History(Data);
        Updater = new FeedUpdater(Data, Settings, http);
        Bazaar = new MalwareBazaarUpdater(Data, Settings, http);
        Scanner = new FileScanner(Hashes, Allowed, Settings, Data, ExternalEngine.Content());
        Protection = new ProtectionService(Scanner, Settings, Data);
        Quarantine = new QuarantineStore(Data, Allowed);
        Privacy = new PrivacyMonitor(Settings, Data);
        pendingFile = Path.Combine(Data.Root, "pending.json");
        lastScanFile = Path.Combine(Data.Root, "last-scan.json");
        seenFile = Path.Combine(Data.Root, "seen-exploited.json");
        LastScan = AppData.Load<LastScan>(lastScanFile);
        foreach (var d in AppData.Load<List<Detection>>(pendingFile) ?? [])
            if (File.Exists(d.Path)) Detections.Add(d);
        Detections.CollectionChanged += (_, _) => { SavePending(); Changed(nameof(Detections)); };
        Protection.ThreatFound += d => post(() => OnThreat(d));
        Privacy.SensorStarted += a => post(() => OnSensor(a));
        Privacy.UploadFound += f => post(() => OnUpload(f));
        Protection.AutostartAdded += (entry, signature) => post(() => OnAutostart(entry, signature));
    }

    public AppData Data { get; }
    public Settings Settings { get; }
    public AllowList Allowed { get; }
    public HashStore Hashes { get; } = new();
    public History History { get; }
    public FeedUpdater Updater { get; }
    public MalwareBazaarUpdater Bazaar { get; }
    public FileScanner Scanner { get; }
    public ProtectionService Protection { get; }
    public QuarantineStore Quarantine { get; }
    public PrivacyMonitor Privacy { get; }

    /// <summary>Findings that still need a decision.</summary>
    public ObservableCollection<Detection> Detections { get; } = [];
    /// <summary>Programs that read documents and sent data, since the app started. Holds file names, so it is never saved.</summary>
    public ObservableCollection<UploadFinding> Uploads { get; } = [];
    public VulnerabilityReport? Report { get; private set; }
    public LastScan? LastScan { get; private set; }
    public EngineStatus? Engine { get; private set; }
    public bool Updating { get; private set; }
    public string UpdateMessage { get; private set; } = "";
    /// <summary>The last answer about the abuse.ch key.</summary>
    public string KeyMessage { get; private set; } = "";

    public event PropertyChangedEventHandler? PropertyChanged;
    public event Action<string, string, string>? Notify;      // title, text, page to open

    private void Changed(string name) => PropertyChanged?.Invoke(this, new(name));

    public void Start()
    {
        ReloadRules();
        if (Settings.RealtimeProtection) Protection.Start();
        Privacy.Start();
        _ = Loop();
    }

    private async Task Loop()
    {
        try
        {
            await RefreshReportAsync();
            while (true)
            {
                if (Settings.AutoUpdate) await UpdateAsync();
                await Task.Delay(TimeSpan.FromHours(1), closing.Token);
                Engine = await Task.Run(ExternalEngine.Status);
                Changed(nameof(Engine));
            }
        }
        catch (OperationCanceledException) { }
    }

    public async Task UpdateAsync()
    {
        if (Updating) return;
        Updating = true;
        Changed(nameof(Updating));
        try
        {
            var feed = await Task.Run(() => Updater.UpdateAsync(closing.Token));
            var hashes = Settings.HasAbuseChKey ? await Task.Run(() => Bazaar.UpdateAsync(closing.Token)) : null;
            KeyMessage = hashes?.Message ?? "";
            UpdateMessage = feed.Message + (hashes is null ? "" : " " + hashes.Message);
            if (feed.Changed || hashes?.Changed == true)
            {
                ReloadRules();
                Protection.ForgetResults();
                History.Add("update", "資料已更新", UpdateMessage);
            }
            await RefreshReportAsync();
        }
        finally
        {
            Updating = false;
            Changed(nameof(Updating));
        }
    }

    private void ReloadRules()
    {
        var rules = Updater.LoadRules();
        Hashes.Load(Data, rules);
        Scanner.Rules = rules;
    }

    /// <summary>Match the installed software again. The database is only kept in memory while this runs.</summary>
    public async Task RefreshReportAsync()
    {
        await checking.WaitAsync(closing.Token);
        try
        {
            (Report, Engine) = await Task.Run(() => (SoftwareCheck.Run(Updater), ExternalEngine.Status()));
            Changed(nameof(Report));
            Changed(nameof(Engine));
            NotifyNewExploited();
            // The parsed database is over 100 MB and not needed until the next check, an hour from now.
            await Task.Run(() => GC.Collect(2, GCCollectionMode.Aggressive, blocking: true, compacting: true));
        }
        catch (Exception e) when (e is not OperationCanceledException) { Data.Log("vulnerability check: " + e); }
        finally { checking.Release(); }
    }

    private void NotifyNewExploited()
    {
        if (Report is null) return;
        var current = Report.Affected.SelectMany(a => a.Vulnerabilities.Where(v => v.Priority == Priority.Exploited).Select(v => (a.Name, v.Id))).ToList();
        var seen = AppData.Load<HashSet<string>>(seenFile);
        var fresh = current.Where(c => seen?.Contains(c.Id) != true).ToList();
        if (fresh.Count == 0) return;
        AppData.Save(seenFile, (seen ?? []).Union(current.Select(c => c.Id)).ToHashSet());
        var names = string.Join("、", fresh.Select(f => f.Name).Distinct().Take(3));
        History.Add("vuln", "發現已遭利用的漏洞", names);
        if (Settings.NotifyNewVulnerabilities) Notify?.Invoke("有軟體需要更新", $"{names} 有駭客正在利用的漏洞。", "vuln");
    }

    public void AddDetection(Detection detection)
    {
        for (var i = Detections.Count - 1; i >= 0; i--)
            if (Detections[i].Path.Equals(detection.Path, PathRules.Comparison)) Detections.RemoveAt(i);
        Detections.Insert(0, detection);
    }

    private void OnThreat(Detection d)
    {
        AddDetection(d);
        History.Add("threat", (d.Verdict == Verdict.Malicious ? "發現惡意檔案：" : "發現可疑檔案：") + d.Name, d.DisplayPath);
        Notify?.Invoke(d.Verdict == Verdict.Malicious ? "發現惡意檔案" : "發現可疑檔案", $"{Path.GetFileName(d.Path)}\n按這裡決定如何處理。", "scan");
    }

    private void OnAutostart(AutostartEntry entry, SignatureInfo signature)
    {
        if (entry.IsOwn) return;
        var signer = signature.IsTrusted ? FileTrust.Origin(signature.Signer) : FileTrust.Doubt;
        History.Add("autostart", $"新增了開機自動執行：{entry.Name}", $"{entry.Command}（{signer}）");
        if (!signature.IsTrusted) Notify?.Invoke("新增了開機自動執行的程式", $"{entry.Name}\n{signer}", "home");
    }

    private readonly HashSet<string> warnedSensors = [];

    /// <summary>Tell the user about a program's first use, and once per session about unsigned ones.</summary>
    private void OnSensor(SensorAlert alert)
    {
        var (use, trust) = (alert.Use, alert.Trust);
        if (!alert.FirstTime && (trust.Trusted || warnedSensors.Contains(use.Key))) return;
        warnedSensors.Add(use.Key);
        var what = UseRow.SensorName(use.Sensor);
        var signer = trust.Trusted ? "" : $"（{FileTrust.Doubt}）";
        History.Add("privacy", $"{trust.Name} {(alert.FirstTime ? "第一次" : "")}使用{what}", (use.Packaged ? use.App : use.App + signer));
        Notify?.Invoke($"{trust.Name} 正在使用{what}", (alert.FirstTime ? "這是第一次發現它使用。" : "") + signer + "\n如果不是你開啟的，請按這裡查看。", "privacy");
    }

    private void OnUpload(UploadFinding finding)
    {
        for (var i = Uploads.Count - 1; i >= 0; i--)
            if (Uploads[i].Program.Equals(finding.Program, PathRules.Comparison)) Uploads.RemoveAt(i);
        Uploads.Insert(finding.Level == PrivacyLevel.Warning ? 0 : Uploads.Count(u => u.Level == PrivacyLevel.Warning), finding);
        while (Uploads.Count > 200) Uploads.RemoveAt(Uploads.Count - 1);
        Changed(nameof(Uploads));
        if (finding.Level != PrivacyLevel.Warning) return;
        History.Add("privacy", finding.Title, finding.Program);
        Notify?.Invoke("有程式讀取你的檔案", finding.Title, "uploads");
    }

    public void TrustUploader(string program)
    {
        Settings.TrustedUploaders = [.. Settings.TrustedUploaders, program];      // the monitor reads the old list meanwhile
        for (var i = Uploads.Count - 1; i >= 0; i--)
            if (Uploads[i].Program.Equals(program, PathRules.Comparison)) Uploads.RemoveAt(i);
        SaveSettings();
    }

    public void FinishScan(ScanSummary summary)
    {
        if (!summary.Cancelled)
        {
            LastScan = new(summary.Mode, DateTimeOffset.Now, summary.Checked, summary.Detections.Count);
            AppData.Save(lastScanFile, LastScan);
        }
        History.Add("scan", $"{Words.ModeName(summary.Mode)}{(summary.Cancelled ? "已中斷" : "完成")}", $"檢查 {summary.Checked:N0} 個檔案，發現 {summary.Detections.Count} 個項目");
        Changed(nameof(LastScan));
    }

    /// <summary>Move files to quarantine, asking before a program is ended. Returns what could not be done.</summary>
    public async Task<IReadOnlyList<string>> QuarantineAsync(IReadOnlyList<Detection> chosen, Func<Detection, IReadOnlyList<FileUser>, Task<bool>> mayStop)
    {
        var problems = new List<string>();
        foreach (var detection in chosen)
        {
            var result = await Task.Run(() => Quarantine.Add(detection));
            if (result.Status == QuarantineStatus.InUse)
            {
                await Task.Delay(700);                                  // perhaps another scanner was only passing by
                result = await Task.Run(() => Quarantine.Add(detection));
            }
            if (result is { Status: QuarantineStatus.InUse, Users: { } users } && !users.Any(u => u.IsSystem) && await mayStop(detection, users))
            {
                if (await Task.Run(() => FileUsers.Stop(users))) result = await Task.Run(() => Quarantine.Add(detection));
                else result = result with { Message = "無法結束使用這個檔案的程式。請重新開機後再試。" };
            }
            if (result.Status is QuarantineStatus.Done or QuarantineStatus.Missing)
            {
                Detections.Remove(detection);
                if (result.Status == QuarantineStatus.Done) History.Add("quarantine", "已隔離：" + detection.Name, detection.Path);
            }
            else problems.Add($"{Path.GetFileName(detection.Path)}：{result.Message}");
        }
        return problems;
    }

    public void Trust(Detection detection)
    {
        Allowed.Add(detection.Sha256, Path.GetFileName(detection.InnerPath ?? detection.Path));
        History.Add("trust", "已信任檔案", detection.DisplayPath);
        Detections.Remove(detection);
    }

    public void SaveSettings()
    {
        Settings.Save(Data);
        if (Settings.RealtimeProtection) Protection.Start(); else Protection.Stop();
        Changed(nameof(Settings));
    }

    private void SavePending()
    {
        try { AppData.Save(pendingFile, Detections.ToList()); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { Data.Log("pending: " + e.Message); }
    }

    public void Dispose()
    {
        closing.Cancel();
        Protection.Dispose();
        Privacy.Dispose();
        Scanner.Dispose();
        http.Dispose();
    }
}
