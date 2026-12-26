using System.Windows;
using Forms = System.Windows.Forms;

namespace AntiVirs.App;

public partial class App : Application
{
    /// <summary>One running copy for each data folder.</summary>
    private static readonly string Id = "antiVirs-7b1f0c52" + (Environment.GetEnvironmentVariable("ANTIVIRS_DATA") is { Length: > 0 } folder
        ? "-" + Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(folder.ToLowerInvariant())), 0, 6) : "");
    private Mutex? single;
    private EventWaitHandle? showRequest;
    private Forms.NotifyIcon? tray;
    private MainWindow? window;
    private string notifyPage = "home";

    public static AppServices Services { get; private set; } = null!;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);
        try { showRequest = new EventWaitHandle(false, EventResetMode.AutoReset, $@"Local\{Id}-show"); }
        catch (UnauthorizedAccessException)
        {
            MessageBox.Show("antiVirs 已經以系統管理員身分執行，請從系統匣圖示開啟。", "antiVirs", MessageBoxButton.OK, MessageBoxImage.Information);
            Shutdown();
            return;
        }
        single = new Mutex(true, $@"Local\{Id}", out var first);
        // Restarted with more rights: the first one is on its way out.
        if (!first && e.Args.Contains("--restarted"))
            try { first = single.WaitOne(10000); } catch (AbandonedMutexException) { first = true; }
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

        Services = new AppServices(action => Dispatcher.BeginInvoke(action));
        CreateTray();
        Services.Notify += (title, text, page) =>
        {
            notifyPage = page;
            tray!.ShowBalloonTip(8000, title, text, Forms.ToolTipIcon.Warning);
        };
        Services.Start();
        if (e.Args.Contains("--restarted")) ShowWindow("uploads");
        else if (!e.Args.Contains("--tray")) ShowWindow();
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

    /// <summary>Only after the user asked for it. Windows then shows its own prompt.</summary>
    public void RestartAsAdministrator()
    {
        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(Environment.ProcessPath!, "--restarted") { UseShellExecute = true, Verb = "runas" })?.Dispose();
        }
        catch (System.ComponentModel.Win32Exception e)
        {
            if (e.NativeErrorCode != 1223) Dialogs.Tell("無法以系統管理員身分開啟：" + e.Message);     // 1223: the user said no
            return;
        }
        Shutdown();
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
        single?.Dispose();
        base.OnExit(e);
    }
}
