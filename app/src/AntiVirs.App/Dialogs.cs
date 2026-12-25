using System.Diagnostics;
using System.IO;
using System.Windows;

namespace AntiVirs.App;

public static class Dialogs
{
    public static bool Confirm(string message, string title) =>
        MessageBox.Show(Application.Current.MainWindow!, message, title, MessageBoxButton.OKCancel, MessageBoxImage.Warning, MessageBoxResult.Cancel) == MessageBoxResult.OK;

    public static void Tell(string message, string title = "antiVirs") =>
        MessageBox.Show(Application.Current.MainWindow!, message, title, MessageBoxButton.OK, MessageBoxImage.Information);

    /// <summary>Open a web page or settings page. Only addresses this app builds or ships are passed here.</summary>
    public static void OpenLink(string address)
    {
        if (!address.StartsWith("https://", StringComparison.Ordinal) && !address.StartsWith("ms-settings:", StringComparison.Ordinal)
            && !address.StartsWith("windowsdefender:", StringComparison.Ordinal)) return;
        try { Process.Start(new ProcessStartInfo(address) { UseShellExecute = true })?.Dispose(); }
        catch (System.ComponentModel.Win32Exception e) { Tell("無法開啟：" + e.Message); }
    }

    public static void ShowInExplorer(string path)
    {
        var start = File.Exists(path) ? $"/select,\"{path}\"" : $"\"{Path.GetDirectoryName(path)}\"";
        Process.Start(new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"), start))?.Dispose();
    }
}
