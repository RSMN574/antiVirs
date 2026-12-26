using System.IO;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using AntiVirs.Core.Quarantine;
using AntiVirs.Core.Scanning;
using Microsoft.Win32;

namespace AntiVirs.App.Pages;

public partial class ScanPage : UserControl
{
    private readonly DispatcherTimer timer = new() { Interval = TimeSpan.FromMilliseconds(200) };
    private ScanSession? session;
    private CancellationTokenSource? cancel;
    private string lastSummary = "選擇一種掃描方式。找到的項目會列在這裡，由你決定要不要隔離，程式不會自行移動或刪除檔案。";

    public ScanPage()
    {
        InitializeComponent();
        Results.ItemsSource = App.Services.Detections;
        App.Services.Detections.CollectionChanged += (_, _) => UpdateState();
        timer.Tick += (_, _) => ShowProgress();
        UpdateState();
    }

    private List<Detection> Chosen => [.. Results.SelectedItems.Cast<Detection>()];

    public void StartFile(string file) => Start(ScanMode.Custom, [file]);
    public void StartQuick() => Start(ScanMode.Quick);
    private void Quick(object sender, RoutedEventArgs e) => Start(ScanMode.Quick);

    private void Full(object sender, RoutedEventArgs e)
    {
        if (Dialogs.Confirm("完整掃描會讀取所有本機磁碟的程式、腳本、文件和壓縮檔，可能需要數小時。掃描時可以繼續使用電腦，也可以隨時停止。", "開始完整掃描？")) Start(ScanMode.Full);
    }

    private void Folder(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFolderDialog { Title = "選擇要掃描的資料夾", Multiselect = true };
        if (dialog.ShowDialog() == true) Start(ScanMode.Custom, dialog.FolderNames);
    }

    private void PickFile(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog { Title = "選擇要掃描的檔案", Multiselect = true, DereferenceLinks = false };
        if (dialog.ShowDialog() == true) Start(ScanMode.Custom, dialog.FileNames);
    }

    private async void Start(ScanMode mode, IReadOnlyList<string>? targets = null)
    {
        if (session is not null) return;
        cancel = new CancellationTokenSource();
        session = new ScanSession(App.Services.Scanner, App.Services.Settings);
        session.Detected += d => Dispatcher.BeginInvoke(() => App.Services.AddDetection(d));
        Modes.IsEnabled = false;
        StopButton.IsEnabled = true;
        ProgressPanel.Visibility = Visibility.Visible;
        ShowProgress();
        timer.Start();
        UpdateState();
        try
        {
            var summary = await session.RunAsync(mode, targets, cancel.Token);
            App.Services.FinishScan(summary);
            lastSummary = Words.Of(summary);
        }
        catch (Exception e)
        {
            App.Services.Data.Log("scan: " + e);
            lastSummary = "掃描因為錯誤而中止：" + e.Message;
        }
        finally
        {
            timer.Stop();
            session = null;
            cancel.Dispose();
            cancel = null;
            Modes.IsEnabled = true;
            Bar.Visibility = CurrentFile.Visibility = StopButton.Visibility = Visibility.Collapsed;
            ProgressText.Text = lastSummary;
            UpdateState();
        }
    }

    private void ShowProgress()
    {
        if (session?.Progress is not { } p) return;
        Bar.Visibility = CurrentFile.Visibility = StopButton.Visibility = Visibility.Visible;
        ProgressText.Text = Words.Of(p);
        CurrentFile.Text = p.Current;
    }

    private void Stop(object sender, RoutedEventArgs e)
    {
        StopButton.IsEnabled = false;
        cancel?.Cancel();
    }

    private void Selected(object sender, SelectionChangedEventArgs e) => UpdateState();

    private void UpdateState()
    {
        var any = App.Services.Detections.Count > 0;
        Results.Visibility = Actions.Visibility = any ? Visibility.Visible : Visibility.Collapsed;
        Empty.Visibility = any || ProgressPanel.Visibility == Visibility.Visible ? Visibility.Collapsed : Visibility.Visible;
        Empty.Text = lastSummary;
        var chosen = Chosen;
        QuarantineButton.IsEnabled = IgnoreButton.IsEnabled = chosen.Count > 0;
        TrustButton.IsEnabled = chosen.Count > 0 && chosen.All(d => d.Sha256.Length > 0);
        ShowButton.IsEnabled = chosen.Count == 1;
    }

    private async void QuarantineSelected(object sender, RoutedEventArgs e)
    {
        var chosen = Chosen;
        var names = string.Join("\n", chosen.Take(8).Select(d => d.Path)) + (chosen.Count > 8 ? $"\n…以及另外 {chosen.Count - 8} 個" : "");
        var archives = chosen.Any(d => d.InnerPath is not null) ? "\n\n壓縮檔會整個一起隔離。" : "";
        if (!Dialogs.Confirm($"檔案會加密後移到隔離區，無法再執行。之後可以從隔離區還原。\n\n{names}{archives}", $"隔離 {chosen.Count} 個檔案？")) return;
        IsEnabled = false;
        IReadOnlyList<string> problems;
        try { problems = await App.Services.QuarantineAsync(chosen, (detection, users) => Task.FromResult(OfferToStop(detection, users))); }
        finally { IsEnabled = true; }
        if (problems.Count > 0) Dialogs.Tell("下列檔案沒有隔離，仍在原本的位置：\n\n" + string.Join("\n\n", problems), "部分檔案無法隔離");
    }

    private static bool OfferToStop(Detection detection, IReadOnlyList<FileUser> users)
    {
        var list = string.Join("\n", users.Select(u => $"{u.Name}（PID {u.ProcessId}）"));
        return Dialogs.Confirm($"{Path.GetFileName(detection.Path)} 正在使用中：\n\n{list}\n\n要結束這些程式再隔離嗎？未儲存的內容會遺失。", "結束執行中的程式？");
    }

    private void Trust(object sender, RoutedEventArgs e)
    {
        var chosen = Chosen;
        if (!Dialogs.Confirm($"只有在你確定檔案來源可靠時才這樣做。\n\n{string.Join("\n", chosen.Take(8).Select(d => d.DisplayPath))}", $"信任 {chosen.Count} 個檔案？")) return;
        foreach (var d in chosen) App.Services.Trust(d);
    }

    private void Ignore(object sender, RoutedEventArgs e) { foreach (var d in Chosen) App.Services.Detections.Remove(d); }
    private void Show(object sender, RoutedEventArgs e) => Dialogs.ShowInExplorer(Chosen[0].Path);
}
