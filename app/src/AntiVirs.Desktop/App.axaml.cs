using AntiVirs.Core.Storage;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Markup.Xaml;
using Avalonia.Media;
using Avalonia.Platform;
using Avalonia.Threading;

namespace AntiVirs.Desktop;

public sealed class App : Application
{
    private IClassicDesktopStyleApplicationLifetime desktop = null!;
    private MainWindow? window;
    private bool explained;

    /// <summary>Set when the app will not run, with the reason.</summary>
    public static string? Refusal { get; set; }
    public static SingleInstance Single { get; set; } = null!;
    public static AppServices Services { get; private set; } = null!;
    public static DesktopBus Bus { get; private set; } = null!;
    /// <summary>Set once the window has been opened. The pages only exist inside it.</summary>
    public static MainWindow Main { get; set; } = null!;
    public static WindowIcon WindowIcon { get; private set; } = null!;

    public static IBrush Brush(string name) => (IBrush)Find(name);
    public static Geometry Icon(string name) => (Geometry)Find(name);
    private static object Find(string name) => Current!.TryGetResource(name, Current.ActualThemeVariant, out var found) && found is not null ? found : throw new KeyNotFoundException(name);

    public override void Initialize() => AvaloniaXamlLoader.Load(this);

    public override async void OnFrameworkInitializationCompleted()
    {
        base.OnFrameworkInitializationCompleted();
        if (ApplicationLifetime is not IClassicDesktopStyleApplicationLifetime lifetime) return;
        desktop = lifetime;
        desktop.ShutdownMode = ShutdownMode.OnExplicitShutdown;
        using (var icon = AssetLoader.Open(new("avares://antivirs/Assets/app.png"))) WindowIcon = new(icon);
        if (Refusal is { } why)
        {
            await Dialogs.Ask(null, "不能以 root 執行", why, "關閉");
            desktop.Shutdown(1);
            return;
        }

        Dispatcher.UIThread.UnhandledException += (_, args) =>
        {
            Services.Data.Log("unhandled: " + args.Exception);
            args.Handled = true;
            _ = Dialogs.Ask(window, "發生未預期的錯誤", "已寫入記錄檔。\n\n" + args.Exception.Message, "關閉");
        };
        Services = new AppServices(action => Dispatcher.UIThread.Post(action));
        Bus = new DesktopBus(Services.Data.Log);
        Bus.Clicked += page => Dispatcher.UIThread.Post(() => ShowWindow(page));
        Services.Notify += (title, text, page) => _ = Bus.NotifyAsync(title, text, page);
        Single.ShowRequested += () => Dispatcher.UIThread.Post(() => ShowWindow());
        desktop.Exit += (_, _) => { Services.Dispose(); Bus.Dispose(); };
        ActualThemeVariantChanged += (_, _) => window?.Repaint();

        if (desktop.Args?.Contains("--tray") != true) ShowWindow();
        await Bus.ConnectAsync();
        CreateTray();
        Services.Start();
    }

    private void CreateTray()
    {
        var menu = new NativeMenu();
        void Item(string text, Action action)
        {
            var item = new NativeMenuItem(text);
            item.Click += (_, _) => action();
            menu.Items.Add(item);
        }
        Item("開啟 antiVirs", () => ShowWindow());
        Item("快速掃描", () => { ShowWindow("scan"); window!.StartQuickScan(); });
        Item("立即更新", () => _ = Services.UpdateAsync());
        menu.Items.Add(new NativeMenuItemSeparator());
        Item("結束（停止即時監控）", () => desktop.Shutdown());
        var tray = new TrayIcon { Icon = WindowIcon, ToolTipText = "antiVirs", Menu = menu };
        tray.Clicked += (_, _) => ShowWindow();
        TrayIcon.SetIcons(this, [tray]);
    }

    private void ShowWindow(string? page = null)
    {
        window ??= new MainWindow();
        if (page is not null) window.Open(page);
        window.Show();
        if (window.WindowState == WindowState.Minimized) window.WindowState = WindowState.Normal;
        window.Activate();
    }

    /// <summary>The window was closed. Monitoring goes on in the background, but only when the user can see or choose that.</summary>
    public async Task CloseWindow()
    {
        if (await Bus.HasTrayAsync())
        {
            window!.Hide();
            if (!explained) await Bus.NotifyAsync("antiVirs 仍在背景監控", "要完全結束，請在系統匣圖示上按右鍵。", "home");
            explained = true;
            return;
        }
        var choice = explained ? 0 : await Dialogs.Ask(window, "要在背景繼續監控嗎？",
            "這個桌面不顯示系統匣圖示。繼續監控時看不到圖示，再次開啟 antiVirs 就會叫回這個視窗。發現問題時仍會通知你。", "在背景繼續", "結束 antiVirs", "取消");
        if (choice == 0) { explained = true; window!.Hide(); }
        else if (choice == 1) desktop.Shutdown();
    }
}
