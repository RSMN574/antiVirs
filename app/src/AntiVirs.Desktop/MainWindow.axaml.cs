using System.ComponentModel;
using AntiVirs.Desktop.Pages;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Media;

namespace AntiVirs.Desktop;

public sealed class NavItem(string key, string label, string icon, Func<UserControl> create) : INotifyPropertyChanged
{
    private UserControl? page;
    private int badge;

    public string Key => key;
    public string Label => label;
    public Geometry Icon => App.Icon(icon);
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
    public IBrush BadgeBrush => App.Brush(key == "scan" ? "Danger" : "Warning");
    public event PropertyChangedEventHandler? PropertyChanged;
}

public sealed partial class MainWindow : Window
{
    private readonly NavItem[] items;

    public MainWindow()
    {
        App.Main = this;
        InitializeComponent();
        Icon = App.WindowIcon;
        items =
        [
            new("home", "總覽", "Home", () => new HomePage()),
            new("scan", "掃描", "Search", () => new ScanPage()),
            new("vuln", "漏洞", "Alert", () => new VulnerabilityPage()),
            new("privacy", "隱私", "Eye", () => new PrivacyPage()),
            new("quarantine", "隔離區", "Lock", () => new QuarantinePage()),
            new("settings", "設定", "Sliders", () => new SettingsPage()),
        ];
        Nav.ItemsSource = items;
        ShowPage();                                                         // the list reports its first selection before SelectedItem is set
        App.Services.PropertyChanged += (_, _) => UpdateBadges();
        UpdateBadges();
    }

    private NavItem Item(string key) => items.First(i => i.Key == key);

    private void UpdateBadges()
    {
        Item("scan").Badge = App.Services.Detections.Count;
        Item("privacy").Badge = App.Services.Uploads.Count(u => u.Level == Core.Privacy.PrivacyLevel.Warning);
        Item("vuln").Badge = App.Services.Report?.Affected.Count(a => a.ExploitedCount > 0) ?? 0;
    }

    public void Open(string key)
    {
        Nav.SelectedItem = Item(key == "uploads" ? "privacy" : key);
        if (key == "uploads") ((PrivacyPage)Item("privacy").Page).OpenUploads();
    }

    public void Scan(string file)
    {
        Open("scan");
        ((ScanPage)Item("scan").Page).StartFile(file);
    }

    public void StartQuickScan()
    {
        Open("scan");
        ((ScanPage)Item("scan").Page).StartQuick();
    }

    /// <summary>Colours chosen in code do not follow a change between light and dark by themselves.</summary>
    public void Repaint()
    {
        Host.Content = null;
        ShowPage();
    }

    private void Navigate(object? sender, SelectionChangedEventArgs e) => ShowPage();

    private void ShowPage()
    {
        if (Nav.SelectedItem is NavItem item) Host.Content = item.Page;
    }

    protected override void OnClosing(WindowClosingEventArgs e)
    {
        base.OnClosing(e);
        if (e.CloseReason is WindowCloseReason.ApplicationShutdown or WindowCloseReason.OSShutdown) return;
        e.Cancel = true;
        _ = ((App)Application.Current!).CloseWindow();
    }
}
