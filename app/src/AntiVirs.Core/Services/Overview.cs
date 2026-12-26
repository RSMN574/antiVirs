using AntiVirs.Core.Scanning;
using AntiVirs.Core.Updates;

namespace AntiVirs.Core.Services;

public enum Tone { Good, Quiet, Warning, Danger }

public enum NextStep { ReviewThreats, ReviewVulnerabilities, EnableProtection, QuickScan }

public sealed record StatusLine(string Name, string Value, Tone Tone);

/// <summary>What the first page says: the most urgent thing first, then the state of each part.</summary>
public sealed record Overview(Tone Tone, string Headline, string Detail, string Button, NextStep Step, IReadOnlyList<StatusLine> Lines)
{
    /// <summary>Whether a quick scan needs its own button because the main one does something else.</summary>
    public bool OfferScan => Step != NextStep.QuickScan;

    public static Overview Of(AppServices s)
    {
        var threats = s.Detections.Count;
        var malicious = s.Detections.Count(d => d.Verdict == Verdict.Malicious);
        var exploited = s.Report?.Affected.Count(a => a.ExploitedCount > 0) ?? 0;
        var lines = StateOf(s);

        if (threats > 0)
            return new(malicious > 0 ? Tone.Danger : Tone.Warning, malicious > 0 ? $"發現 {malicious} 個惡意檔案" : $"有 {threats} 個可疑檔案等你決定",
                "檔案還在原本的位置。請先看過原因，再選擇隔離或信任。", "查看並處理", NextStep.ReviewThreats, lines);
        if (exploited > 0)
            return new(Tone.Warning, $"{exploited} 個軟體有駭客正在利用的漏洞", "更新到新版本就能修補。這不代表電腦已被入侵。", "查看要更新的軟體", NextStep.ReviewVulnerabilities, lines);
        if (!s.Settings.RealtimeProtection)
            return new(Tone.Warning, "即時監控已關閉", "新下載的檔案不會自動檢查。", "開啟即時監控", NextStep.EnableProtection, lines);
        if (s.LastScan is null)
            return new(Tone.Quiet, "還沒掃描過這台電腦", "快速掃描會檢查下載、桌面、暫存資料夾、開機程式和執行中的程式。", "開始快速掃描", NextStep.QuickScan, lines);
        return new(Tone.Good, "目前沒有需要處理的項目", "掃描沒有找到已知的威脅。沒有工具能保證找出全部" + ExternalEngine.Reminder, "再掃描一次", NextStep.QuickScan, lines);
    }

    private static StatusLine[] StateOf(AppServices s)
    {
        var feed = s.Updater.Installed;
        var stale = feed is null || DateTimeOffset.Now - feed.Generated > FeedUpdater.StaleAfter;
        var unwatched = s.Protection.Incomplete;
        var (engine, engineTone) = ExternalEngine.Describe(s.Engine);
        return
        [
            new("即時監控", s.Protection.Running
                ? $"監看 {s.Protection.Folders.Count} 個位置，已檢查 {s.Protection.Scanned:N0} 個新檔案。檔案出現後才會檢查，不會在執行前攔截。"
                    + (unwatched.Count > 0 ? $"系統的監看數量已用完，這些位置沒有完整監看：{string.Join("、", unwatched.Take(3))}{(unwatched.Count > 3 ? $"，以及另外 {unwatched.Count - 3} 個" : "")}。" : "")
                : "已關閉", s.Protection.Running && unwatched.Count == 0 ? Tone.Good : Tone.Warning),
            new("隱私監控", (s.Settings.WatchSensors, s.Settings.WatchUploads) switch
            {
                (false, false) => "已關閉",
                (true, false) => $"監看{Privacy.SensorUsage.Covered}。",
                (false, true) => "監看讀取文件並上傳的程式。",
                _ => $"監看{Privacy.SensorUsage.Covered}，以及讀取文件並上傳的程式。",
            }, s.Settings.WatchSensors || s.Settings.WatchUploads ? Tone.Good : Tone.Quiet),
            new(ExternalEngine.Name, engine, engineTone),
            new("漏洞資料", feed is null
                ? "還沒有資料。" + s.UpdateMessage
                : $"{feed.Counts.Cves:N0} 筆 CVE、{feed.Counts.Kev:N0} 筆已遭利用，{Words.For(feed.Generated)} 產生{(stale ? "。已超過 24 小時沒有新資料" : "")}", stale ? Tone.Warning : Tone.Good),
            new("惡意程式特徵碼", s.Settings.HasAbuseChKey ? $"{s.Hashes.Count:N0} 筆" : "只有內建規則。到設定加入免費的 abuse.ch 金鑰，可以取得最新特徵碼。",
                s.Settings.HasAbuseChKey ? Tone.Good : Tone.Quiet),
            new("上次掃描", s.LastScan is { } last ? $"{Words.For(last.Finished)} {Words.ModeName(last.Mode)}，檢查 {last.Checked:N0} 個檔案" : "還沒掃描過", s.LastScan is null ? Tone.Quiet : Tone.Good),
        ];
    }
}
