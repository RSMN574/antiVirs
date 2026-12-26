using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using AntiVirs.Core.Storage;

namespace AntiVirs.Desktop;

/// <summary>One running copy for each data folder. A second start asks the first one to show its window.</summary>
public sealed class SingleInstance : IDisposable
{
    private readonly FileStream held;
    private readonly Socket? listener;
    private readonly string address;

    public event Action? ShowRequested;

    private SingleInstance(FileStream held, string address)
    {
        this.held = held;
        this.address = address;
        try
        {
            File.Delete(address);                                           // left behind by a crash; the lock says nobody uses it
            listener = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
            listener.Bind(new UnixDomainSocketEndPoint(address));
            listener.Listen(4);
            _ = Task.Run(Listen);
        }
        catch (Exception e) when (e is SocketException or IOException or UnauthorizedAccessException) { listener = null; }
    }

    public static SingleInstance? Claim(AppData data)
    {
        // A socket path may only have about 100 characters, so it does not go into the data folder.
        var runtime = Environment.GetEnvironmentVariable("XDG_RUNTIME_DIR") is { Length: > 0 and < 60 } r && Directory.Exists(r) ? r : null;
        var address = Path.Combine(runtime ?? data.Root, "antivirs-" + Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(data.Root)), 0, 6) + ".sock");
        FileStream held;
        try { held = new FileStream(Path.Combine(data.Root, "running.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None); }
        catch (IOException)
        {
            try
            {
                using var client = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                client.Connect(new UnixDomainSocketEndPoint(address));
            }
            catch (SocketException) { Console.Error.WriteLine("antiVirs 已經在執行。"); }
            return null;
        }
        return new(held, address);
    }

    private async Task Listen()
    {
        try
        {
            while (true)
            {
                using var _ = await listener!.AcceptAsync();
                ShowRequested?.Invoke();
            }
        }
        catch (Exception e) when (e is SocketException or ObjectDisposedException) { }
    }

    public void Dispose()
    {
        listener?.Dispose();
        try { File.Delete(address); } catch (IOException) { }
        held.Dispose();
    }
}
