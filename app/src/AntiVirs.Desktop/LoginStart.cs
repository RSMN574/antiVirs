using AntiVirs.Core.Storage;

namespace AntiVirs.Desktop;

/// <summary>Starts antiVirs at login, through an XDG autostart file. Only when the user turns it on.</summary>
public static class LoginStart
{
    private static string File => Path.Combine(Environment.GetEnvironmentVariable("XDG_CONFIG_HOME") is { Length: > 0 } config && Path.IsPathRooted(config) ? config
        : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".config"), "autostart", "antivirs.desktop");

    public static bool Enabled
    {
        get => System.IO.File.Exists(File);
        set
        {
            if (!value) { System.IO.File.Delete(File); return; }
            // TryExec: after antiVirs is removed, desktops skip the entry without an error.
            var text = $"[Desktop Entry]\nType=Application\nName=antiVirs\nComment=背景監控\nTryExec={Environment.ProcessPath!.Replace("\\", "\\\\")}\nExec={Quote(Environment.ProcessPath!)} --tray\nIcon=antivirs\nTerminal=false\nX-GNOME-Autostart-enabled=true\n";
            AppData.WriteAtomic(File, System.Text.Encoding.UTF8.GetBytes(text));
        }
    }

    /// <summary>The quoting rules of the Desktop Entry format: quotes, then the backslash of the file format itself, and % doubled.</summary>
    internal static string Quote(string path) =>
        "\"" + string.Concat(path.Select(c => c is '"' or '`' or '$' ? "\\\\" + c : c == '\\' ? "\\\\\\\\" : c == '%' ? "%%" : c.ToString())) + "\"";
}
