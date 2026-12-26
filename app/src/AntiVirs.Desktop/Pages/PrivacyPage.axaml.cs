using AntiVirs.Core.Privacy;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Threading;

namespace AntiVirs.Desktop.Pages;

public sealed partial class PrivacyPage : UserControl
{
    private static AppServices Services => App.Services;
    private bool refreshing;

    public PrivacyPage()
    {
        InitializeComponent();
        Uploads.ItemsSource = Services.Uploads;
        Services.Uploads.CollectionChanged += (_, _) => UpdateState();
        Services.Privacy.SensorsChanged += () => Dispatcher.UIThread.Post(Refresh);
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        Refresh();
    }

    private async void Refresh()
    {
        UpdateState();
        if (refreshing) return;
        refreshing = true;
        try
        {
            var chosen = (Uses.SelectedItem as UseRow)?.Use.Key;
            // Where a program comes from is read from disk the first time.
            var rows = await Task.Run(() => Services.Privacy.Sensors.Select(u => new UseRow(u, Services.Privacy.TrustOf(u))).ToList());
            Uses.ItemsSource = rows;
            Uses.SelectedItem = rows.FirstOrDefault(r => r.Use.Key == chosen);
            var now = rows.Where(r => r.Use.InUse).ToList();
            Now.ItemsSource = now;
            NowTitle.Text = !Services.Settings.WatchSensors ? $"已在設定中關閉{SensorUsage.Covered}的監控。"
                : now.Count > 0 ? "正在使用中"
                : SensorUsage.Available ? "目前沒有程式在使用相機、麥克風或擷取螢幕。"
                : "目前沒有程式直接使用相機或錄音裝置。找不到 PipeWire 或 PulseAudio，所以無法得知有沒有程式在錄音或擷取螢幕。";
        }
        finally { refreshing = false; }
        UpdateState();
    }

    private void UpdateState()
    {
        var use = Uses.SelectedItem as UseRow;
        ScanUseButton.IsEnabled = ShowUseButton.IsEnabled = use is { Use.Packaged: false } && File.Exists(use.Use.App);
        ScanUploadButton.IsEnabled = ShowUploadButton.IsEnabled = TrustButton.IsEnabled = Uploads.SelectedItem is not null;
        Uploads.IsVisible = UploadActions.IsVisible = Services.Uploads.Count > 0;
        NoUploads.IsVisible = Services.Uploads.Count == 0;
        Uses.IsVisible = UseActions.IsVisible = Services.Privacy.Sensors.Count > 0;
        NoUses.IsVisible = !Uses.IsVisible;
        NoUses.Text = Services.Settings.WatchSensors ? "還沒有看到任何程式使用。" : "";
        Mode.Text = !Services.Settings.WatchUploads ? "已在設定中關閉這項監控。"
            : "這裡列出 10 分鐘內讀過文件、也有上傳資料的程式。antiVirs 看不到上傳的內容，所以不代表傳出去的就是這些文件。\n"
            + "這是定時檢查：讀完就關的檔案、很短的連線、UDP（包括 HTTP/3），以及其他使用者與 root 的程式都看不到。";
    }

    private void Selected(object? sender, SelectionChangedEventArgs e) => UpdateState();

    private void Switch(object? sender, RoutedEventArgs e)
    {
        if (UploadPane is null) return;                                     // still loading
        SensorPane.IsVisible = ShowSensors.IsChecked == true;
        UploadPane.IsVisible = !SensorPane.IsVisible;
    }

    public void OpenUploads() => ShowUploads.IsChecked = true;

    private void ScanUse(object? sender, RoutedEventArgs e) => App.Main.Scan(((UseRow)Uses.SelectedItem!).Use.App);
    private async void ShowUse(object? sender, RoutedEventArgs e) => await Dialogs.ShowFile(this, ((UseRow)Uses.SelectedItem!).Use.App);
    private void ScanUpload(object? sender, RoutedEventArgs e) => App.Main.Scan(((UploadFinding)Uploads.SelectedItem!).Program);
    private async void ShowUpload(object? sender, RoutedEventArgs e) => await Dialogs.ShowFile(this, ((UploadFinding)Uploads.SelectedItem!).Program);

    private async void Trust(object? sender, RoutedEventArgs e)
    {
        var finding = (UploadFinding)Uploads.SelectedItem!;
        if (!await Dialogs.Confirm(this, "不再提醒這個程式？", $"之後 {finding.Name} 讀取文件並上傳時，不會再列出或通知。可以在設定中恢復。\n\n{finding.Program}", "不再提醒")) return;
        Services.TrustUploader(finding.Program);
    }
}
