using System.Windows;
using System.Windows.Controls;
using AntiVirs.Core.Privacy;

namespace AntiVirs.App.Pages;

public partial class PrivacyPage : UserControl
{
    private static AppServices Services => App.Services;
    private bool refreshing;

    public PrivacyPage()
    {
        InitializeComponent();
        Uploads.ItemsSource = Services.Uploads;
        Services.Uploads.CollectionChanged += (_, _) => UpdateState();
        Services.Privacy.SensorsChanged += () => Dispatcher.BeginInvoke(Refresh);
        IsVisibleChanged += (_, _) => { if (IsVisible) Refresh(); };
        Refresh();
    }

    private async void Refresh()
    {
        UpdateState();
        if (refreshing) return;
        refreshing = true;
        if (Uses.ItemsSource is null) NowTitle.Text = "正在讀取使用紀錄…";
        try
        {
            var chosen = (Uses.SelectedItem as UseRow)?.Use.Key;
            // Signatures are read from disk the first time.
            var rows = await Task.Run(() => Services.Privacy.Sensors.AsParallel().AsOrdered().Select(u => new UseRow(u, Services.Privacy.TrustOf(u))).ToList());
            Uses.ItemsSource = rows;
            Uses.SelectedItem = rows.FirstOrDefault(r => r.Use.Key == chosen);
            var now = rows.Where(r => r.Use.InUse).ToList();
            Now.ItemsSource = now;
            NowTitle.Text = !Services.Settings.WatchSensors ? "已在設定中關閉相機、麥克風與位置的監控。"
                : now.Count > 0 ? "正在使用中" : "目前沒有程式在使用相機、麥克風、位置或擷取螢幕。";
        }
        finally { refreshing = false; }
        UpdateState();
    }

    private void UpdateState()
    {
        var use = Uses.SelectedItem as UseRow;
        PermissionButton.IsEnabled = use is not null;
        ScanUseButton.IsEnabled = ShowUseButton.IsEnabled = use is { Use.Packaged: false } && System.IO.File.Exists(use.Use.App);
        ScanUploadButton.IsEnabled = ShowUploadButton.IsEnabled = TrustButton.IsEnabled = Uploads.SelectedItem is not null;
        NoUploads.Visibility = Services.Uploads.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        PreciseButton.Visibility = Environment.IsPrivilegedProcess ? Visibility.Collapsed : Visibility.Visible;
        Mode.Text = !Services.Settings.WatchUploads ? "已在設定中關閉這項監控。"
            : Services.Privacy.Precise ? "精確模式：在讀檔與上傳發生時就記錄。少數特殊的讀檔方式仍可能漏掉。"
            : Environment.IsPrivilegedProcess ? "精確模式無法啟動，改用定時檢查。"
            : "目前是定時檢查，讀完就關的檔案可能漏掉。精確模式需要系統管理員權限。";
    }

    private void Selected(object sender, SelectionChangedEventArgs e) => UpdateState();

    private void Switch(object sender, RoutedEventArgs e)
    {
        if (UploadPane is null) return;                                     // still loading
        SensorPane.Visibility = ShowSensors.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        UploadPane.Visibility = ShowUploads.IsChecked == true ? Visibility.Visible : Visibility.Collapsed;
        UpdateState();
    }

    public void OpenUploads() => ShowUploads.IsChecked = true;

    private void OpenPermission(object sender, RoutedEventArgs e) => Dialogs.OpenLink("ms-settings:privacy-" + ((UseRow)Uses.SelectedItem).Use.Sensor switch
    {
        Sensor.Camera => "webcam", Sensor.Microphone => "microphone", Sensor.Location => "location", Sensor.Screen => "graphicscaptureprogrammatic", _ => "contacts",
    });

    private void ScanUse(object sender, RoutedEventArgs e) => ((MainWindow)Window.GetWindow(this)).Scan(((UseRow)Uses.SelectedItem).Use.App);
    private void ShowUse(object sender, RoutedEventArgs e) => Dialogs.ShowInExplorer(((UseRow)Uses.SelectedItem).Use.App);
    private void ScanUpload(object sender, RoutedEventArgs e) => ((MainWindow)Window.GetWindow(this)).Scan(((UploadFinding)Uploads.SelectedItem).Program);
    private void ShowUpload(object sender, RoutedEventArgs e) => Dialogs.ShowInExplorer(((UploadFinding)Uploads.SelectedItem).Program);

    private void Trust(object sender, RoutedEventArgs e)
    {
        var finding = (UploadFinding)Uploads.SelectedItem;
        if (!Dialogs.Confirm($"之後 {finding.Name} 讀取文件並上傳時，不會再列出或通知。可以在設定中恢復。\n\n{finding.Program}", "不再提醒這個程式？")) return;
        Services.TrustUploader(finding.Program);
    }

    private void GoPrecise(object sender, RoutedEventArgs e)
    {
        if (!Dialogs.Confirm("antiVirs 會關閉，再以系統管理員身分重新開啟。Windows 會先詢問你是否允許。\n\n"
            + "精確模式用 Windows 的事件追蹤，記錄哪個程式讀了哪些文件、上傳了多少資料。只看檔名和大小，不讀內容，結束程式就停止。", "改用精確模式？")) return;
        ((App)Application.Current).RestartAsAdministrator();
    }
}
