using AntiVirs.Core.Scanning;
using AntiVirs.Core.Storage;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;

namespace AntiVirs.Desktop.Pages;

public sealed partial class SettingsPage : UserControl
{
    private static Settings Settings => App.Services.Settings;

    public SettingsPage()
    {
        InitializeComponent();
        About.Text = $"antiVirs {typeof(SettingsPage).Assembly.GetName().Version?.ToString(3)}，MIT 授權。介面字型是 Noto Sans TC（SIL Open Font License 1.1）。\n"
            + "這是一般權限的程式，會在檔案出現或程式啟動後立刻檢查，無法在執行前攔截，也看不到其他使用者與 root 的程式。";
        App.Services.PropertyChanged += (_, _) => { if (TopLevel.GetTopLevel(this) is not null) Fill(); };
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        Fill();
    }

    private void Fill()
    {
        Realtime.IsChecked = Settings.RealtimeProtection;
        Processes.IsChecked = Settings.WatchProcesses;
        Autostart.IsChecked = Settings.WatchAutostart;
        Processes.IsEnabled = Autostart.IsEnabled = Settings.RealtimeProtection;
        Sensors.IsChecked = Settings.WatchSensors;
        UploadWatch.IsChecked = Settings.WatchUploads;
        ResetUploaders.IsVisible = Settings.TrustedUploaders.Count > 0;
        UseEngine.IsChecked = Settings.UseDefender && ExternalEngine.Available;
        UseEngine.IsEnabled = ExternalEngine.Available;
        UseEngine.Content = "快速與自訂掃描後，再用 ClamAV 掃描一次" + (ExternalEngine.Available ? "" : "（沒有安裝 ClamAV）");
        AutoUpdate.IsChecked = Settings.AutoUpdate;
        NotifyVulns.IsChecked = Settings.NotifyNewVulnerabilities;
        LaunchAtLogin.IsChecked = LoginStart.Enabled;
        Excluded.ItemsSource = Settings.ExcludedPaths.ToList();
        Trusted.ItemsSource = App.Services.Allowed.Items;
        RemoveKeyButton.IsEnabled = Settings.HasAbuseChKey;
        if (string.IsNullOrEmpty(KeyStatus.Text)) KeyStatus.Text = Settings.HasAbuseChKey ? $"已設定金鑰，目前有 {App.Services.Hashes.Count:N0} 筆特徵碼。" : "尚未設定。";
        Sources.Text = App.Services.Updater.Installed is { } m
            ? $"發行版的安全資料 {m.Sources.Linux}\nCISA KEV {m.Sources.Kev}\nEPSS {m.Sources.Epss}\n偵測規則 {App.Services.Scanner.Rules.Version}"
            : "還沒有下載過資料。" + App.Services.UpdateMessage;
    }

    private void Save(object? sender, RoutedEventArgs e)
    {
        Settings.RealtimeProtection = Realtime.IsChecked == true;
        Settings.WatchProcesses = Processes.IsChecked == true;
        Settings.WatchAutostart = Autostart.IsChecked == true;
        Settings.WatchSensors = Sensors.IsChecked == true;
        Settings.WatchUploads = UploadWatch.IsChecked == true;
        if (UseEngine.IsEnabled) Settings.UseDefender = UseEngine.IsChecked == true;
        Settings.AutoUpdate = AutoUpdate.IsChecked == true;
        Settings.NotifyNewVulnerabilities = NotifyVulns.IsChecked == true;
        App.Services.SaveSettings();
    }

    private void ResetTrustedUploaders(object? sender, RoutedEventArgs e)
    {
        Settings.TrustedUploaders = [];
        App.Services.SaveSettings();
    }

    private async void ToggleLogin(object? sender, RoutedEventArgs e)
    {
        try { LoginStart.Enabled = LaunchAtLogin.IsChecked == true; }
        catch (Exception problem) when (problem is IOException or UnauthorizedAccessException) { await Dialogs.Tell(this, "無法變更自動啟動", problem.Message); }
        LaunchAtLogin.IsChecked = LoginStart.Enabled;
    }

    private async void AddExcluded(object? sender, RoutedEventArgs e)
    {
        var chosen = await Dialogs.Pick(this, "選擇不要掃描的資料夾", folders: true, several: false);
        if (chosen is not [var folder, ..] || Settings.ExcludedPaths.Contains(folder)) return;
        if (!await Dialogs.Confirm(this, "不掃描這個資料夾？", $"這個資料夾裡的惡意檔案將不會被發現。\n\n{folder}", "不掃描")) return;
        Settings.ExcludedPaths.Add(folder);
        App.Services.SaveSettings();
    }

    private void RemoveExcluded(object? sender, RoutedEventArgs e)
    {
        if (Excluded.SelectedItem is string path && Settings.ExcludedPaths.Remove(path)) App.Services.SaveSettings();
    }

    private void RemoveTrusted(object? sender, RoutedEventArgs e)
    {
        if (Trusted.SelectedItem is not AllowedFile file) return;
        App.Services.Allowed.Remove(file.Sha256);
        App.Services.Protection.ForgetResults();
        Fill();
    }

    private async void SaveKey(object? sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(Key.Text)) { KeyStatus.Text = "請先貼上金鑰。"; return; }
        Settings.SetAbuseChKey(Key.Text);
        Key.Text = "";
        App.Services.SaveSettings();
        SaveKeyButton.IsEnabled = false;
        KeyStatus.Text = "正在下載特徵碼…";
        try
        {
            await App.Services.UpdateAsync();
            KeyStatus.Text = App.Services.KeyMessage is { Length: > 0 } message ? message : "已儲存金鑰，下次更新時會使用。";
        }
        finally { SaveKeyButton.IsEnabled = true; }
    }

    private void RemoveKey(object? sender, RoutedEventArgs e)
    {
        Settings.SetAbuseChKey(null);
        KeyStatus.Text = "已移除金鑰。已下載的特徵碼仍會使用。";
        App.Services.SaveSettings();
    }

    private async void GetKey(object? sender, RoutedEventArgs e) => await Dialogs.OpenLink(this, "https://auth.abuse.ch/");
    private async void OpenProject(object? sender, RoutedEventArgs e) => await Dialogs.OpenLink(this, "https://github.com/RSMN574/antiVirs");
    private async void OpenData(object? sender, RoutedEventArgs e) => await Dialogs.ShowFile(this, App.Services.Data.SettingsFile);
}
