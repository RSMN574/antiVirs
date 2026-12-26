using AntiVirs.Core.Quarantine;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Interactivity;

namespace AntiVirs.Desktop.Pages;

public sealed partial class QuarantinePage : UserControl
{
    public QuarantinePage() => InitializeComponent();

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        Reload();
    }

    private QuarantineItem? Chosen => Items.SelectedItem as QuarantineItem;

    private void Reload()
    {
        var items = App.Services.Quarantine.Items();
        Items.ItemsSource = items;
        Items.IsVisible = Actions.IsVisible = items.Count > 0;
        Summary.Text = items.Count == 0 ? "隔離區是空的。你在掃描結果中選擇隔離的檔案會放在這裡。" : $"{items.Count} 個檔案已加密保存，無法執行。確定不需要之後再永久刪除。";
        Selected(this, null);
    }

    private void Selected(object? sender, SelectionChangedEventArgs? e) => RestoreButton.IsEnabled = DeleteButton.IsEnabled = Chosen is not null;

    private async void Restore(object? sender, RoutedEventArgs e)
    {
        if (Chosen is not { } item) return;
        if (!await Dialogs.Confirm(this, "還原並信任這個檔案？", $"檔案會回到原本的位置，而且以後不再回報。只有在你確定這是誤判時才還原。\n\n{item.OriginalPath}\n偵測為：{item.ThreatName}", "還原並信任")) return;
        var (ok, message) = await Task.Run(() => App.Services.Quarantine.Restore(item.Id));
        if (ok) App.Services.History.Add("restore", "已從隔離區還原", item.OriginalPath);
        else await Dialogs.Tell(this, "無法還原", message);
        Reload();
    }

    private async void Delete(object? sender, RoutedEventArgs e)
    {
        if (Chosen is not { } item) return;
        if (!await Dialogs.Confirm(this, "永久刪除這個檔案？", $"刪除後無法復原。\n\n{item.OriginalPath}", "永久刪除")) return;
        App.Services.Quarantine.DeleteForever(item.Id);
        App.Services.History.Add("delete", "已永久刪除隔離的檔案", item.OriginalPath);
        Reload();
    }
}
