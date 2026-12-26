using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Layout;
using Avalonia.Media;
using Avalonia.Platform.Storage;

namespace AntiVirs.Desktop;

public static class Dialogs
{
    /// <returns>The number of the chosen button, or -1 when the dialog was closed. The last button is the harmless one and gets the focus.</returns>
    public static async Task<int> Ask(Window? owner, string title, string message, params string[] buttons)
    {
        var chosen = -1;
        var window = new Window
        {
            Title = "antiVirs", Width = 480, SizeToContent = SizeToContent.Height, MaxHeight = 620, CanResize = false, ShowInTaskbar = owner is null, Icon = App.WindowIcon,
            WindowStartupLocation = owner is null ? WindowStartupLocation.CenterScreen : WindowStartupLocation.CenterOwner,
        };
        var row = new WrapPanel { HorizontalAlignment = HorizontalAlignment.Right, Margin = new(0, 20, 0, 0) };
        for (var i = 0; i < buttons.Length; i++)
        {
            var number = i;
            var button = new Button { Content = buttons[i], Margin = new(8, 0, 0, 0), IsCancel = i == buttons.Length - 1 };
            if (i == 0 && buttons.Length > 1) button.Classes.Add("accent");
            button.Click += (_, _) => { chosen = number; window.Close(); };
            row.Children.Add(button);
        }
        var heading = new TextBlock { Text = title, FontSize = 18, FontWeight = FontWeight.SemiBold, TextWrapping = TextWrapping.Wrap };
        AutomationProperties.SetHeadingLevel(heading, 1);
        var grid = new Grid { Margin = new(24), RowDefinitions = new("Auto,*,Auto") };
        var text = new ScrollViewer { Content = new SelectableTextBlock { Text = message, TextWrapping = TextWrapping.Wrap }, Margin = new(0, 12, 0, 0) };
        Grid.SetRow(text, 1);
        Grid.SetRow(row, 2);
        grid.Children.AddRange([heading, text, row]);
        window.Content = grid;
        window.Opened += (_, _) => row.Children[^1].Focus(NavigationMethod.Tab);
        if (owner is { IsVisible: true }) await window.ShowDialog(owner);
        else
        {
            var closed = new TaskCompletionSource();
            window.Closed += (_, _) => closed.SetResult();
            window.Show();
            await closed.Task;
        }
        return chosen;
    }

    public static async Task<bool> Confirm(Visual from, string title, string message, string action) =>
        await Ask(TopLevel.GetTopLevel(from) as Window, title, message, action, "取消") == 0;

    public static Task Tell(Visual from, string title, string message) => Ask(TopLevel.GetTopLevel(from) as Window, title, message, "關閉");

    /// <summary>Let the user choose files or folders. The dialog belongs to the desktop, and some desktops do not have one.</summary>
    public static async Task<IReadOnlyList<string>> Pick(Visual from, string title, bool folders, bool several)
    {
        if (TopLevel.GetTopLevel(from) is not { } top) return [];
        try
        {
            IReadOnlyList<IStorageItem> items = folders
                ? await top.StorageProvider.OpenFolderPickerAsync(new() { Title = title, AllowMultiple = several })
                : await top.StorageProvider.OpenFilePickerAsync(new() { Title = title, AllowMultiple = several });
            return [.. items.Select(i => i.TryGetLocalPath()).OfType<string>()];
        }
        catch (Exception problem) when (problem is not OutOfMemoryException)
        {
            App.Services.Data.Log("The file dialog could not be opened: " + problem.Message);
            await Tell(from, "無法開啟選擇檔案的視窗", "這個桌面環境沒有可用的檔案選擇視窗。安裝 xdg-desktop-portal 和適合你桌面的 xdg-desktop-portal-gtk 或 xdg-desktop-portal-kde 後再試一次。\n\n也可以在終端機用 antivirs-cli scan 加上路徑來掃描。");
            return [];
        }
    }

    /// <summary>Open a web page. Only addresses this app builds or ships are passed here.</summary>
    public static async Task OpenLink(Visual from, string address)
    {
        if (!address.StartsWith("https://", StringComparison.Ordinal)) return;
        if (TopLevel.GetTopLevel(from) is { } top && !await top.Launcher.LaunchUriAsync(new Uri(address))) await Tell(from, "無法開啟瀏覽器", address);
    }

    public static async Task ShowFile(Visual from, string path)
    {
        if (File.Exists(path) && await App.Bus.ShowFileAsync(path)) return;
        if (TopLevel.GetTopLevel(from) is not { } top) return;
        var folder = await top.StorageProvider.TryGetFolderFromPathAsync(Path.GetDirectoryName(path)!);
        if (folder is null || !await top.Launcher.LaunchFileAsync(folder)) await Tell(from, "無法開啟檔案管理員", path);
    }
}
