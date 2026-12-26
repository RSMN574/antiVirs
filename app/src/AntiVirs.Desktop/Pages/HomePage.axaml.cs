using Avalonia;
using Avalonia.Controls;
using Avalonia.Interactivity;
using Avalonia.Threading;

namespace AntiVirs.Desktop.Pages;

public sealed partial class HomePage : UserControl
{
    private static MainWindow Window => App.Main;
    private Action primary = () => { };

    public HomePage()
    {
        InitializeComponent();
        App.Services.PropertyChanged += (_, _) => Refresh();
        App.Services.History.Added += _ => Dispatcher.UIThread.Post(Refresh);
        Window.Activated += (_, _) => Refresh();
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        Refresh();
    }

    private void Refresh()
    {
        if (!IsLoaded && TopLevel.GetTopLevel(this) is null) return;       // another page is open
        var s = App.Services;
        var overview = Overview.Of(s);
        Mark.Background = App.Brush(overview.Tone.ToString());
        Headline.Text = overview.Headline;
        Detail.Text = overview.Detail;
        Primary.Content = overview.Button;
        primary = overview.Step switch
        {
            NextStep.ReviewThreats => () => Window.Open("scan"),
            NextStep.ReviewVulnerabilities => () => Window.Open("vuln"),
            NextStep.EnableProtection => () => { s.Settings.RealtimeProtection = true; s.SaveSettings(); },
            _ => Window.StartQuickScan,
        };
        ScanButton.IsVisible = overview.OfferScan;
        UpdateButton.IsEnabled = !s.Updating;
        UpdateButton.Content = s.Updating ? "正在更新…" : "立即更新資料";
        Rows.ItemsSource = overview.Lines;

        var latest = s.History.Latest(8);
        Activity.ItemsSource = latest;
        NoActivity.IsVisible = latest.Count == 0;
    }

    private void PrimaryClick(object? sender, RoutedEventArgs e) => primary();
    private void QuickScan(object? sender, RoutedEventArgs e) => Window.StartQuickScan();
    private async void UpdateNow(object? sender, RoutedEventArgs e) => await App.Services.UpdateAsync();
}
