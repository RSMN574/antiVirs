using System.Windows;
using Forms = System.Windows.Forms;

namespace AntiVirs.App;

public partial class App : Application
{
    private const string Id = "antiVirs-7b1f0c52";
    private Mutex? single;
    private EventWaitHandle? showRequest;
    private Forms.NotifyIcon? tray;
    private MainWindow? window;
    private string notifyPage = "home";

    public static AppServices Services { get; private set; } = null!;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        showRequest = new EventWaitHandle(false, EventResetMode.AutoReset, $@"Local\{Id}-show");
        single = new Mutex(true, $@"Local\{Id}", out var first);
        if (!first)
        {
            showRequest.Set();
            Shutdown();
            return;
        }
        ThreadPool.RegisterWaitForSingleObject(showRequest, (_, _) => Dispatcher.BeginInvoke(() => ShowWindow()), null, -1, false);
        DispatcherUnhandledException += (_, args) =>
        {
            Services.Data.Log("unhandled: " + args.Exception);
            MessageBox.Show("發生未預期的錯誤，已寫入記錄檔。\n\n" + args.Exception.Message, "antiVirs", MessageBoxButton.OK, MessageBoxImage.Error);
            args.Handled = true;
        };

        Services = new AppServices();
        CreateTray();
        Services.Notify += (title, text, page) =>
        {
            notifyPage = page;
            tray!.ShowBalloonTip(8000, title, text, Forms.ToolTipIcon.Warning);
        };
        Services.Start();
        if (!e.Args.Contains("--tray")) ShowWindow();
    }

    private void CreateTray()
    {
        using var icon = GetResourceStream(new Uri("pack://application:,,,/Assets/app.ico")).Stream;
        var menu = new Forms.ContextMenuStrip();
        menu.Items.Add("開啟 antiVirs", null, (_, _) => ShowWindow());
        menu.Items.Add("快速掃描", null, (_, _) => { ShowWindow("scan"); window!.StartQuickScan(); });
        menu.Items.Add("立即更新", null, async (_, _) => await Services.UpdateAsync());
        menu.Items.Add(new Forms.ToolStripSeparator());
        menu.Items.Add("結束（停止即時監控）", null, (_, _) => Shutdown());
        tray = new Forms.NotifyIcon { Icon = new System.Drawing.Icon(icon, Forms.SystemInformation.SmallIconSize), Text = "antiVirs", Visible = true, ContextMenuStrip = menu };
        tray.MouseClick += (_, args) => { if (args.Button == Forms.MouseButtons.Left) ShowWindow(); };
        tray.BalloonTipClicked += (_, _) => ShowWindow(notifyPage);
    }

    private void ShowWindow(string? page = null)
    {
        window ??= new MainWindow();
        if (page is not null) window.Open(page);
        window.Show();
        if (window.WindowState == WindowState.Minimized) window.WindowState = WindowState.Normal;
        window.Activate();
    }

    public void ExplainTray() => tray?.ShowBalloonTip(5000, "antiVirs 仍在背景監控", "要完全結束，請在系統匣圖示上按右鍵。", Forms.ToolTipIcon.Info);

    protected override void OnExit(ExitEventArgs e)
    {
        if (tray is not null) { tray.Visible = false; tray.Dispose(); }
        Services?.Dispose();
        base.OnExit(e);
    }
}
