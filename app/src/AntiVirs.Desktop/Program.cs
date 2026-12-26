using AntiVirs.Core.Storage;
using Avalonia;

namespace AntiVirs.Desktop;

internal static class Program
{
    /// <summary>--tray starts in the background, as at login.</summary>
    [STAThread]
    public static int Main(string[] args)
    {
        if (Environment.IsPrivilegedProcess)
        {
            // Everything on the user's screen could then control a program with all rights.
            const string why = "請用一般使用者開啟 antiVirs，不要用 root 或 sudo。需要系統管理員權限的檢查，請改用命令列版：sudo antivirs-cli";
            Console.Error.WriteLine(why);
            App.Refusal = why;
            return Build().StartWithClassicDesktopLifetime([]);
        }
        SingleInstance? claimed;
        try { claimed = SingleInstance.Claim(AppData.Default()); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            Console.Error.WriteLine("無法使用資料夾：" + e.Message);
            return 1;
        }
        using var single = claimed;
        if (single is null) return 0;                                       // the running one shows its window
        App.Single = single;
        return Build().StartWithClassicDesktopLifetime(args);
    }

    private static AppBuilder Build() => AppBuilder.Configure<App>().UsePlatformDetect().With(new X11PlatformOptions { WmClass = "antivirs" });
}
