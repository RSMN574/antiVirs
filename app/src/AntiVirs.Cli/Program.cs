using System.Text;
using AntiVirs.Core.Scanning;
using AntiVirs.Core.Storage;
using AntiVirs.Core.Updates;
using AntiVirs.Core.Vulnerabilities;

// Report-only command line. Quarantine needs a person to confirm, so it lives in the desktop app.
Console.OutputEncoding = Encoding.UTF8;
var data = AppData.Default();
var settings = Settings.Load(data);
using var http = FeedUpdater.CreateClient();
var updater = new FeedUpdater(data, settings, http);
using var cancel = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) => { e.Cancel = true; cancel.Cancel(); };

switch (args)
{
    case ["update"]:
        var feed = await updater.UpdateAsync(cancel.Token);
        Console.WriteLine(feed.Message);
        Console.WriteLine((await new MalwareBazaarUpdater(data, settings, http).UpdateAsync(cancel.Token)).Message);
        return feed.Ok ? 0 : 1;

    case ["vuln"]:
        if (updater.LoadDatabase() is not { } database)
        {
            Console.Error.WriteLine("還沒有漏洞資料，請先執行 antivirs-cli update");
            return 1;
        }
        var report = VulnerabilityMatcher.Check(database, updater.LoadCatalog(), Inventory.Installed(), Inventory.Windows());
        Console.WriteLine($"已安裝 {report.Installed} 個程式，可比對 {report.Recognised} 個（{report.NoVersion} 個沒有可用的版本號）。");
        foreach (var item in report.Affected)
        {
            Console.WriteLine($"\n[{item.Priority}] {item.Name} {item.Version}：{item.Vulnerabilities.Count} 個漏洞，{item.ExploitedCount} 個已遭利用；修正版本 {item.FixedIn ?? "未知"}");
            foreach (var v in item.Vulnerabilities.Take(3))
                Console.WriteLine($"  {v.Id}  CVSS {v.Record.Cvss?.ToString("0.0") ?? "-"}  EPSS {v.Record.Epss?.ToString("P1") ?? "-"}  {v.Record.Summary}");
        }
        return report.Affected.Count == 0 ? 0 : 2;

    case ["scan", .. var paths] when paths.Length > 0:
        var hashes = new HashStore();
        var rules = updater.LoadRules();
        hashes.Load(data, rules);
        using (var scanner = new FileScanner(hashes, new AllowList(data), settings, data, new Amsi()) { Rules = rules })
        {
            var session = new ScanSession(scanner, settings);
            session.Detected += d => Console.WriteLine($"[{d.Verdict}] {d.DisplayPath}\n    {d.Name}（{d.Source}，{d.Score}）{string.Join("；", d.Reasons)}");
            var mode = paths[0] switch { "--quick" => ScanMode.Quick, "--full" => ScanMode.Full, _ => ScanMode.Custom };
            using var ticker = new Timer(_ =>
            {
                var p = session.Progress;
                Console.Error.WriteLine($"  … {p.Stage}：看過 {p.Seen:N0}，檢查 {p.Checked:N0}　{p.Current}");
            }, null, 5000, 5000);
            var summary = await session.RunAsync(mode, paths, cancel.Token);
            ticker.Change(Timeout.Infinite, Timeout.Infinite);
            Console.WriteLine($"\n看過 {summary.Seen:N0} 個檔案，檢查 {summary.Checked:N0} 個，發現 {summary.Detections.Count} 個，耗時 {summary.Duration:mm\\:ss}{(summary.Cancelled ? "（已中斷）" : "")}");
            foreach (var (reason, count) in summary.Skipped) Console.WriteLine($"  略過 {count}：{reason}");
            if (summary.DefenderNote.Length > 0) Console.WriteLine(summary.DefenderNote);
            return summary.Detections.Count == 0 ? 0 : 2;
        }

    case ["status"]:
        var defender = Defender.Status();
        Console.WriteLine($"Defender：{(defender.ProtectionHealthy == true ? "正常" : defender.ProtectionHealthy == false ? "需要注意" : "未知")}，病毒碼 {defender.SignatureVersion}（{defender.SignatureDate:yyyy-MM-dd HH:mm}）");
        Console.WriteLine(updater.Installed is { } m ? $"漏洞資料：{m.Generated.ToLocalTime():yyyy-MM-dd HH:mm}，{m.Counts.Cves:N0} 筆 CVE，{m.Counts.Kev:N0} 筆 KEV" : "漏洞資料：尚未下載");
        return 0;

    default:
        Console.WriteLine("""
            antivirs-cli update               更新漏洞資料與特徵碼
            antivirs-cli vuln                 檢查已安裝軟體的已知漏洞
            antivirs-cli scan --quick|--full  快速或完整掃描
            antivirs-cli scan <路徑>...       掃描指定的檔案或資料夾
            antivirs-cli status               顯示防護狀態
            """);
        return args.Length == 0 ? 0 : 64;
}
