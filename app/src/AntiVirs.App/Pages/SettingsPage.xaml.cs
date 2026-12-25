using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;
using AntiVirs.Core.Storage;
using Microsoft.Win32;

namespace AntiVirs.App.Pages;

public partial class SettingsPage : UserControl
{
    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run", RunName = "antiVirs";
    private static string ForensicsTool => Path.Combine(AppContext.BaseDirectory, "forensics", "Run-Forensics.cmd");
    private static Settings Settings => App.Services.Settings;

    public SettingsPage()
    {
        InitializeComponent();
        Forensics.Visibility = File.Exists(ForensicsTool) ? Visibility.Visible : Visibility.Collapsed;
        About.Text = $"antiVirs {typeof(SettingsPage).Assembly.GetName().Version?.ToString(3)}，MIT 授權。\n"
            + "這是一般權限的程式，會在檔案出現或程式啟動後立刻檢查，無法在執行前攔截。它用來輔助 Microsoft Defender，請不要關閉 Defender。";
        IsVisibleChanged += (_, _) => { if (IsVisible) Fill(); };
        App.Services.PropertyChanged += (_, _) => { if (IsVisible) Fill(); };
    }

    private void Fill()
    {
        Realtime.IsChecked = Settings.RealtimeProtection;
        Processes.IsChecked = Settings.WatchProcesses;
        Autostart.IsChecked = Settings.WatchAutostart;
        Processes.IsEnabled = Autostart.IsEnabled = Settings.RealtimeProtection;
        Sensors.IsChecked = Settings.WatchSensors;
        UploadWatch.IsChecked = Settings.WatchUploads;
        ResetUploaders.Visibility = Settings.TrustedUploaders.Count > 0 ? Visibility.Visible : Visibility.Collapsed;
        UseDefender.IsChecked = Settings.UseDefender;
        AutoUpdate.IsChecked = Settings.AutoUpdate;
        NotifyVulns.IsChecked = Settings.NotifyNewVulnerabilities;
        using (var key = Registry.CurrentUser.OpenSubKey(RunKey)) LaunchAtLogin.IsChecked = key?.GetValue(RunName) is not null;
        Excluded.ItemsSource = Settings.ExcludedPaths.ToList();
        Trusted.ItemsSource = App.Services.Allowed.Items;
        RemoveKeyButton.IsEnabled = Settings.HasAbuseChKey;
        if (KeyStatus.Text.Length == 0) KeyStatus.Text = Settings.HasAbuseChKey ? $"已設定金鑰，目前有 {App.Services.Hashes.Count:N0} 筆特徵碼。" : "尚未設定。";
        Sources.Text = App.Services.Updater.Installed is { } m
            ? $"NVD {m.Sources.Nvd}\nCVE.org {m.Sources.CveOrgDay} {m.Sources.CveOrg}\nCISA KEV {m.Sources.Kev}\nEPSS {m.Sources.Epss}\n偵測規則 {App.Services.Scanner.Rules.Version}"
            : "還沒有下載過資料。" + App.Services.UpdateMessage;
    }

    private void Save(object sender, RoutedEventArgs e)
    {
        Settings.RealtimeProtection = Realtime.IsChecked == true;
        Settings.WatchProcesses = Processes.IsChecked == true;
        Settings.WatchAutostart = Autostart.IsChecked == true;
        Settings.WatchSensors = Sensors.IsChecked == true;
        Settings.WatchUploads = UploadWatch.IsChecked == true;
        Settings.UseDefender = UseDefender.IsChecked == true;
        Settings.AutoUpdate = AutoUpdate.IsChecked == true;
        Settings.NotifyNewVulnerabilities = NotifyVulns.IsChecked == true;
        App.Services.SaveSettings();
    }

    private void ResetTrustedUploaders(object sender, RoutedEventArgs e)
    {
        Settings.TrustedUploaders = [];
        App.Services.SaveSettings();
    }

    private void ToggleLogin(object sender, RoutedEventArgs e)
    {
        using var key = Registry.CurrentUser.CreateSubKey(RunKey);
        if (LaunchAtLogin.IsChecked == true) key.SetValue(RunName, $"\"{Environment.ProcessPath}\" --tray");
        else key.DeleteValue(RunName, throwOnMissingValue: false);
    }

    private void AddExcluded(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFolderDialog { Title = "選擇不要掃描的資料夾" };
        if (dialog.ShowDialog() != true || Settings.ExcludedPaths.Contains(dialog.FolderName, StringComparer.OrdinalIgnoreCase)) return;
        if (!Dialogs.Confirm($"這個資料夾裡的惡意檔案將不會被發現。\n\n{dialog.FolderName}", "不掃描這個資料夾？")) return;
        Settings.ExcludedPaths.Add(dialog.FolderName);
        App.Services.SaveSettings();
    }

    private void RemoveExcluded(object sender, RoutedEventArgs e)
    {
        if (Excluded.SelectedItem is string path && Settings.ExcludedPaths.Remove(path)) App.Services.SaveSettings();
    }

    private void RemoveTrusted(object sender, RoutedEventArgs e)
    {
        if (Trusted.SelectedItem is not AllowedFile file) return;
        App.Services.Allowed.Remove(file.Sha256);
        App.Services.Protection.ForgetResults();
        Fill();
    }

    private async void SaveKey(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(Key.Password)) { KeyStatus.Text = "請先貼上金鑰。"; return; }
        Settings.SetAbuseChKey(Key.Password);
        Key.Clear();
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

    private void RemoveKey(object sender, RoutedEventArgs e)
    {
        Settings.SetAbuseChKey(null);
        KeyStatus.Text = "已移除金鑰。已下載的特徵碼仍會使用。";
        App.Services.SaveSettings();
    }

    private void RunForensics(object sender, RoutedEventArgs e)
    {
        if (!Dialogs.Confirm("會開啟一個命令列視窗，約需 5 到 8 分鐘，完成後自動開啟報告。報告內含個人資料，請不要公開分享。", "執行鑑識？")) return;
        Process.Start(new ProcessStartInfo(ForensicsTool) { UseShellExecute = true, WorkingDirectory = Path.GetDirectoryName(ForensicsTool) })?.Dispose();
    }

    private void GetKey(object sender, RoutedEventArgs e) => Dialogs.OpenLink("https://auth.abuse.ch/");
    private void OpenProject(object sender, RoutedEventArgs e) => Dialogs.OpenLink("https://github.com/RSMN574/antiVirs");
    private void OpenData(object sender, RoutedEventArgs e) => Dialogs.ShowInExplorer(App.Services.Data.SettingsFile);
}
