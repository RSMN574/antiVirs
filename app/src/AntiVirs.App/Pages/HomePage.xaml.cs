using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using AntiVirs.Core.Scanning;
using AntiVirs.Core.Updates;

namespace AntiVirs.App.Pages;

public sealed record StatusRow(string Name, string Value, Brush Brush);

public partial class HomePage : UserControl
{
    private readonly MainWindow window;
    private Action primary = () => { };

    public HomePage(MainWindow window)
    {
        this.window = window;
        InitializeComponent();
        App.Services.PropertyChanged += (_, _) => Refresh();
        App.Services.History.Added += _ => Dispatcher.BeginInvoke(Refresh);
        IsVisibleChanged += (_, _) => { if (IsVisible) Refresh(); };
    }

    private static Brush Colour(string key) => (Brush)Application.Current.Resources[key];

    private void Refresh()
    {
        var s = App.Services;
        var threats = s.Detections.Count;
        var malicious = s.Detections.Count(d => d.Verdict == Verdict.Malicious);
        var exploited = s.Report?.Affected.Count(a => a.ExploitedCount > 0) ?? 0;

        if (threats > 0)
            Say(malicious > 0 ? "Danger" : "Warning", malicious > 0 ? $"發現 {malicious} 個惡意檔案" : $"有 {threats} 個可疑檔案等你決定",
                "檔案還在原本的位置。請先看過原因，再選擇隔離或信任。", "查看並處理", () => window.Open("scan"));
        else if (exploited > 0)
            Say("Warning", $"{exploited} 個軟體有駭客正在利用的漏洞", "更新到新版本就能修補。這不代表電腦已被入侵。", "查看要更新的軟體", () => window.Open("vuln"));
        else if (!s.Settings.RealtimeProtection)
            Say("Warning", "即時監控已關閉", "新下載的檔案不會自動檢查。", "開啟即時監控", () => { s.Settings.RealtimeProtection = true; s.SaveSettings(); });
        else if (s.LastScan is null)
            Say("Quiet", "還沒掃描過這台電腦", "快速掃描會檢查下載、桌面、暫存資料夾、開機程式和執行中的程式。", "開始快速掃描", window.StartQuickScan);
        else
            Say("Good", "目前沒有需要處理的項目", "掃描沒有找到已知的威脅。沒有工具能保證找出全部，請維持 Defender 開啟。", "再掃描一次", window.StartQuickScan);
        ScanButton.Visibility = threats > 0 || exploited > 0 || !s.Settings.RealtimeProtection ? Visibility.Visible : Visibility.Collapsed;

        UpdateButton.IsEnabled = !s.Updating;
        UpdateButton.Content = s.Updating ? "正在更新…" : "立即更新資料";

        var feed = s.Updater.Installed;
        var stale = feed is null || DateTimeOffset.Now - feed.Generated > FeedUpdater.StaleAfter;
        Rows.ItemsSource = new StatusRow[]
        {
            new("即時監控", s.Protection.Running
                ? $"監看 {s.Protection.Folders.Count} 個位置，已檢查 {s.Protection.Scanned:N0} 個新檔案。檔案出現後才會檢查，不會在執行前攔截。"
                : "已關閉", Colour(s.Protection.Running ? "Good" : "Warning")),
            new("隱私監控", (s.Settings.WatchSensors, s.Settings.WatchUploads) switch
            {
                (false, false) => "已關閉",
                (true, false) => "監看相機、麥克風、位置與螢幕擷取。",
                (false, true) => "監看讀取文件並上傳的程式。",
                _ => "監看相機、麥克風、位置、螢幕擷取，以及讀取文件並上傳的程式。",
            }, Colour(s.Settings.WatchSensors || s.Settings.WatchUploads ? "Good" : "Quiet")),
            new("Microsoft Defender", s.Defender switch
            {
                null => "正在讀取…",
                { ProtectionHealthy: true } d => $"正常，病毒碼 {d.SignatureVersion}{(d.SignatureDate is { } date ? $"（{date:yyyy-MM-dd}）" : "")}",
                { ProtectionHealthy: false } => "需要注意，請開啟 Windows 安全性查看",
                _ => "無法判斷狀態",
            }, Colour(s.Defender?.ProtectionHealthy switch { true => "Good", false => "Danger", _ => "Quiet" })),
            new("漏洞資料", feed is null
                ? "還沒有資料。" + s.UpdateMessage
                : $"{feed.Counts.Cves:N0} 筆 CVE、{feed.Counts.Kev:N0} 筆已遭利用，{Text(feed.Generated)} 產生{(stale ? "。已超過 24 小時沒有新資料" : "")}", Colour(stale ? "Warning" : "Good")),
            new("惡意程式特徵碼", s.Settings.HasAbuseChKey ? $"{s.Hashes.Count:N0} 筆" : "只有內建規則。到設定加入免費的 abuse.ch 金鑰，可以取得最新特徵碼。",
                Colour(s.Settings.HasAbuseChKey ? "Good" : "Quiet")),
            new("上次掃描", s.LastScan is { } last ? $"{Text(last.Finished)} {AppServices.ModeName(last.Mode)}，檢查 {last.Checked:N0} 個檔案" : "還沒掃描過", Colour(s.LastScan is null ? "Quiet" : "Good")),
        };

        var latest = s.History.Latest(8);
        Activity.ItemsSource = latest;
        NoActivity.Visibility = latest.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private static string Text(DateTimeOffset time) => time.ToLocalTime().ToString("yyyy-MM-dd HH:mm");

    private void Say(string colour, string headline, string detail, string button, Action action)
    {
        Mark.Background = Colour(colour);
        Headline.Text = headline;
        Detail.Text = detail;
        Primary.Content = button;
        primary = action;
    }

    private void PrimaryClick(object sender, RoutedEventArgs e) => primary();
    private void QuickScan(object sender, RoutedEventArgs e) => window.StartQuickScan();
    private async void UpdateNow(object sender, RoutedEventArgs e) => await App.Services.UpdateAsync();
}
