using System.Net;
using Tmds.DBus.Protocol;

namespace AntiVirs.Desktop;

/// <summary>What the desktop offers over D-Bus: notifications, whether there is a tray, and showing a file in the file manager.</summary>
public sealed class DesktopBus(Action<string> log) : IDisposable
{
    private const string Notifications = "org.freedesktop.Notifications", NotificationsPath = "/org/freedesktop/Notifications";
    private readonly Dictionary<uint, string> pages = [];
    private DBusConnection? connection;
    private bool markup;

    /// <summary>A notification was clicked. Carries the page it belongs to.</summary>
    public event Action<string>? Clicked;

    public bool Connected => connection is not null;

    public async Task ConnectAsync()
    {
        if (DBusAddress.Session is not { } address) return;
        var bus = new DBusConnection(address);
        try
        {
            await bus.ConnectAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
            connection = bus;
        }
        catch (Exception e) when (e is DBusExceptionBase or IOException or TimeoutException or System.Net.Sockets.SocketException) { log("session bus: " + e.Message); bus.Dispose(); return; }
        try
        {
            var abilities = await bus.CallMethodAsync(Call(Notifications, NotificationsPath, Notifications, "GetCapabilities"), static (m, _) => m.GetBodyReader().ReadArrayOfString());
            markup = abilities.Contains("body-markup");
            await bus.AddMatchAsync(new MatchRule { Type = MessageType.Signal, Interface = Notifications, Member = "ActionInvoked", Path = NotificationsPath },
                static (m, _) => { var r = m.GetBodyReader(); return r.ReadUInt32(); },
                (Notification<uint> n) => { if (n.HasValue && Page(n.Value) is { } page) Clicked?.Invoke(page); }, emitOnCapturedContext: false);
        }
        catch (DBusExceptionBase e) { log("notifications: " + e.Message); }
    }

    private string? Page(uint id) { lock (pages) return pages.GetValueOrDefault(id); }

    public async Task NotifyAsync(string title, string text, string page)
    {
        if (connection is null) return;
        // File names go into the text. Some desktops would read tags in them.
        if (markup) text = WebUtility.HtmlEncode(text);
        try
        {
            var id = await connection.CallMethodAsync(Call(Notifications, NotificationsPath, Notifications, "Notify", "susssasa{sv}i", w =>
            {
                w.WriteString("antiVirs");
                w.WriteUInt32(0);
                w.WriteString("antivirs");
                w.WriteString(title);
                w.WriteString(text);
                w.WriteArray(["default", "開啟"]);
                w.WriteDictionary(new Dictionary<string, VariantValue> { ["desktop-entry"] = "antivirs" });
                w.WriteInt32(-1);
            }), static (m, _) => m.GetBodyReader().ReadUInt32());
            lock (pages)
            {
                if (pages.Count > 100) pages.Clear();
                pages[id] = page;
            }
        }
        catch (DBusExceptionBase e) { log("notification: " + e.Message); }
    }

    /// <summary>Whether something shows tray icons. GNOME does not without an extension.</summary>
    public async Task<bool> HasTrayAsync()
    {
        if (connection is null) return false;
        try
        {
            if (!await connection.CallMethodAsync(Call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "NameHasOwner", "s", w => w.WriteString("org.kde.StatusNotifierWatcher")),
                static (m, _) => m.GetBodyReader().ReadBool())) return false;
            return await connection.CallMethodAsync(Call("org.kde.StatusNotifierWatcher", "/StatusNotifierWatcher", "org.freedesktop.DBus.Properties", "Get", "ss", w =>
            {
                w.WriteString("org.kde.StatusNotifierWatcher");
                w.WriteString("IsStatusNotifierHostRegistered");
            }), static (m, _) => m.GetBodyReader().ReadVariantValue().GetBool());
        }
        catch (Exception e) when (e is DBusExceptionBase or InvalidOperationException) { return false; }
    }

    /// <summary>Opens the file manager with the file selected. False when no file manager can do that.</summary>
    public async Task<bool> ShowFileAsync(string path)
    {
        if (connection is null) return false;
        var address = "file://" + string.Join('/', path.Split('/').Select(Uri.EscapeDataString));
        try
        {
            await connection.CallMethodAsync(Call("org.freedesktop.FileManager1", "/org/freedesktop/FileManager1", "org.freedesktop.FileManager1", "ShowItems", "ass", w =>
            {
                w.WriteArray([address]);
                w.WriteString("");
            }));
            return true;
        }
        catch (DBusExceptionBase) { return false; }
    }

    private delegate void Arguments(ref MessageWriter writer);

    private MessageBuffer Call(string service, string path, string @interface, string member, string? signature = null, Action<Body>? arguments = null)
    {
        var writer = connection!.GetMessageWriter();
        try
        {
            writer.WriteMethodCallHeader(service, path, @interface, member, signature);
            if (arguments is not null)
            {
                var body = new Body();
                arguments(body);
                foreach (var part in body.Parts) part(ref writer);
            }
            return writer.CreateMessage();
        }
        finally { writer.Dispose(); }
    }

    /// <summary>The arguments of a call, in order. MessageWriter itself cannot be passed to a lambda.</summary>
    private sealed class Body
    {
        public readonly List<Arguments> Parts = [];
        public void WriteString(string value) => Parts.Add((ref MessageWriter w) => w.WriteString(value));
        public void WriteUInt32(uint value) => Parts.Add((ref MessageWriter w) => w.WriteUInt32(value));
        public void WriteInt32(int value) => Parts.Add((ref MessageWriter w) => w.WriteInt32(value));
        public void WriteArray(string[] value) => Parts.Add((ref MessageWriter w) => w.WriteArray(value));
        public void WriteDictionary(Dictionary<string, VariantValue> value) => Parts.Add((ref MessageWriter w) => w.WriteDictionary(value));
    }

    public void Dispose() => connection?.Dispose();
}
