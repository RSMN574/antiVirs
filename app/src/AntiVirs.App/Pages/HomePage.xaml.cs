using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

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

    private static Brush Colour(Tone tone) => (Brush)Application.Current.Resources[tone.ToString()];

    private void Refresh()
    {
        var s = App.Services;
        var overview = Overview.Of(s);
        Mark.Background = Colour(overview.Tone);
        Headline.Text = overview.Headline;
        Detail.Text = overview.Detail;
        Primary.Content = overview.Button;
        primary = overview.Step switch
        {
            NextStep.ReviewThreats => () => window.Open("scan"),
            NextStep.ReviewVulnerabilities => () => window.Open("vuln"),
            NextStep.EnableProtection => () => { s.Settings.RealtimeProtection = true; s.SaveSettings(); },
            _ => window.StartQuickScan,
        };
        ScanButton.Visibility = overview.OfferScan ? Visibility.Visible : Visibility.Collapsed;
        UpdateButton.IsEnabled = !s.Updating;
        UpdateButton.Content = s.Updating ? "正在更新…" : "立即更新資料";
        Rows.ItemsSource = overview.Lines.Select(l => new StatusRow(l.Name, l.Value, Colour(l.Tone))).ToList();

        var latest = s.History.Latest(8);
        Activity.ItemsSource = latest;
        NoActivity.Visibility = latest.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private void PrimaryClick(object sender, RoutedEventArgs e) => primary();
    private void QuickScan(object sender, RoutedEventArgs e) => window.StartQuickScan();
    private async void UpdateNow(object sender, RoutedEventArgs e) => await App.Services.UpdateAsync();
}
