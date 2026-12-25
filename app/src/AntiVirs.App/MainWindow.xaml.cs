using System.ComponentModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using AntiVirs.App.Pages;

namespace AntiVirs.App;

public sealed class NavItem(string key, string label, string icon, Func<UserControl> create) : INotifyPropertyChanged
{
    private UserControl? page;
    private int badge;

    public string Key => key;
    public string Label => label;
    public string Icon => icon;
    public UserControl Page => page ??= create();
    public int Badge
    {
        get => badge;
        set
        {
            badge = value;
            PropertyChanged?.Invoke(this, new(nameof(Badge)));
            PropertyChanged?.Invoke(this, new(nameof(HasBadge)));
        }
    }
    public bool HasBadge => badge > 0;
    public Brush BadgeBrush => (Brush)Application.Current.Resources[key == "scan" ? "Danger" : "Warning"];
    public event PropertyChangedEventHandler? PropertyChanged;
}

public partial class MainWindow : Window
{
    private readonly NavItem[] items;
    private bool explained;

    public MainWindow()
    {
        InitializeComponent();
        items =
        [
            new("home", "總覽", "\uE80F", () => new HomePage(this)),
            new("scan", "掃描", "\uE721", () => new ScanPage()),
            new("vuln", "漏洞", "\uE7BA", () => new VulnerabilityPage()),
            new("privacy", "隱私", "\uE890", () => new PrivacyPage()),
            new("quarantine", "隔離區", "\uE72E", () => new QuarantinePage()),
            new("settings", "設定", "\uE713", () => new SettingsPage()),
        ];
        Nav.ItemsSource = items;
        Nav.SelectedIndex = 0;
        App.Services.PropertyChanged += (_, _) => UpdateBadges();
        UpdateBadges();
    }

    private void UpdateBadges()
    {
        items[1].Badge = App.Services.Detections.Count;
        items[3].Badge = App.Services.Uploads.Count(u => u.Level == Core.Privacy.PrivacyLevel.Warning);
        items[2].Badge = App.Services.Report?.Affected.Count(a => a.ExploitedCount > 0) ?? 0;
    }

    public void Open(string key)
    {
        Nav.SelectedItem = items.First(i => i.Key == (key == "uploads" ? "privacy" : key));
        if (key == "uploads") ((PrivacyPage)items[3].Page).OpenUploads();
    }

    public void Scan(string file)
    {
        Open("scan");
        ((ScanPage)items[1].Page).StartFile(file);
    }

    public void StartQuickScan()
    {
        Open("scan");
        ((ScanPage)items[1].Page).StartQuick();
    }

    private void Navigate(object sender, SelectionChangedEventArgs e)
    {
        if (Nav.SelectedItem is NavItem item) Host.Content = item.Page;
        else if (e.RemovedItems.Count > 0) Nav.SelectedItem = e.RemovedItems[0];
    }

    /// <summary>Closing the window keeps the monitoring in the tray. Say so once.</summary>
    protected override void OnClosing(CancelEventArgs e)
    {
        e.Cancel = true;
        Hide();
        if (!explained) ((App)Application.Current).ExplainTray();
        explained = true;
    }
}
