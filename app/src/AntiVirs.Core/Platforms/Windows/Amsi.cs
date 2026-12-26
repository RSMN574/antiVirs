using System.Runtime.InteropServices;

namespace AntiVirs.Core.Scanning;

/// <summary>Asks the antivirus engine that is active in Windows (normally Defender) about a block of data.</summary>
public sealed partial class Amsi : IContentEngine
{
    private nint context;

    public Amsi()
    {
        try { if (AmsiInitialize("antiVirs", out context) != 0) context = 0; }
        catch (DllNotFoundException) { context = 0; }
    }

    public bool Available => context != 0;

    public unsafe bool IsMalware(ReadOnlySpan<byte> data, string name)
    {
        if (context == 0 || data.IsEmpty) return false;
        fixed (byte* p = data)
            return AmsiScanBuffer(context, p, (uint)data.Length, name, 0, out var result) == 0 && result >= 32768;
    }

    public void Dispose()
    {
        var old = Interlocked.Exchange(ref context, 0);
        if (old != 0) AmsiUninitialize(old);
    }

    [LibraryImport("amsi.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial int AmsiInitialize(string appName, out nint context);

    [LibraryImport("amsi.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static unsafe partial int AmsiScanBuffer(nint context, byte* buffer, uint length, string contentName, nint session, out int result);

    [LibraryImport("amsi.dll")]
    private static partial void AmsiUninitialize(nint context);
}
