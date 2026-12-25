using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Runtime.CompilerServices;
using System.Text;

namespace AntiVirs.Core.Privacy;

/// <summary>What the two Windows event providers say, decoded. Layouts are those of their published manifests.</summary>
internal static class TraceEvents
{
    public static readonly Guid Files = new("edd08927-9cc4-4e65-b970-c2560fb5c289"), Network = new("7dd42a49-5329-4832-8dfd-43d979153a88");

    /// <summary>Event 12: a file is opened.</summary>
    public static (ulong File, string Name)? Opened(int version, ReadOnlySpan<byte> data)
    {
        var (file, options, name) = version == 0 ? (16, 24, 36) : (8, 20, 32);
        if (data.Length < name + 2 || (BinaryPrimitives.ReadUInt32LittleEndian(data[options..]) & 1) != 0) return null;     // a folder
        var text = Encoding.Unicode.GetString(data[name..(data.Length - (data.Length - name) % 2)]);
        var end = text.IndexOf('\0');
        return (BinaryPrimitives.ReadUInt64LittleEndian(data[file..]), end < 0 ? text : text[..end]);
    }

    /// <summary>Event 15: a file is read.</summary>
    public static ulong? Read(int version, ReadOnlySpan<byte> data)
    {
        var file = version == 0 ? 24 : 16;
        return data.Length < file + 8 ? null : BinaryPrimitives.ReadUInt64LittleEndian(data[file..]);
    }

    /// <summary>Events 10, 26, 42 and 58: data sent over TCP or UDP. Traffic inside this PC does not count.</summary>
    public static (int Process, uint Bytes)? Sent(int id, ReadOnlySpan<byte> data)
    {
        var v6 = id is 26 or 58;
        if (id is not (10 or 26 or 42 or 58) || data.Length < 8 + (v6 ? 16 : 4)) return null;
        var address = data.Slice(8, v6 ? 16 : 4);
        if (new System.Net.IPAddress(address) is var ip && (System.Net.IPAddress.IsLoopback(ip) || ip.IsIPv4MappedToIPv6 && System.Net.IPAddress.IsLoopback(ip.MapToIPv4()))) return null;
        return (BinaryPrimitives.ReadInt32LittleEndian(data), BinaryPrimitives.ReadUInt32LittleEndian(data[4..]));
    }
}

/// <summary>
/// Precise mode: a live Windows event trace of files read and bytes sent, by process. Files that are already
/// cached and mapped into memory cause no read event.
/// Windows only allows this to administrators. Only names and sizes are in the events, never content.
/// </summary>
public sealed unsafe partial class FileTrace : IDisposable
{
    private const string SessionName = "antiVirs-privacy";
    private const int MaxOpen = 50000;
    private readonly Dictionary<ulong, (int Process, string Path)> open = [];
    private readonly Func<string, bool> wanted;
    private readonly Action<int, string> read;
    private readonly Action<int, long> sent;
    private readonly Action<string> log;
    private readonly GCHandle self;
    private readonly ulong session;
    private readonly ulong consumer;
    private readonly Thread pump;

    /// <param name="wanted">Quick test on the path. Runs for every file opened on the PC.</param>
    public static FileTrace? Start(Func<string, bool> wanted, Action<int, string> read, Action<int, long> sent, Action<string> log)
    {
        if (!Environment.IsPrivilegedProcess) return null;
        try { return new FileTrace(wanted, read, sent, log); }
        catch (System.ComponentModel.Win32Exception e) { log("file trace: " + e.Message); return null; }
    }

    private FileTrace(Func<string, bool> wanted, Action<int, string> read, Action<int, long> sent, Action<string> log)
    {
        (this.wanted, this.read, this.sent, this.log) = (wanted, read, sent, log);
        Control(0);                                                         // left behind by a crash
        var properties = Properties();
        try
        {
            ulong id;
            fixed (char* name = SessionName) Check(StartTrace(&id, name, properties));
            session = id;
        }
        finally { NativeMemory.Free(properties); }
        self = GCHandle.Alloc(this);
        try
        {
            Enable(TraceEvents.Files, 0x80 | 0x100);                        // open, read
            Enable(TraceEvents.Network, 0x10 | 0x20);                       // IPv4, IPv6
            fixed (char* name = SessionName)
            {
                var file = stackalloc byte[448];                            // EVENT_TRACE_LOGFILEW, 64-bit
                new Span<byte>(file, 448).Clear();
                *(char**)(file + 8) = name;
                *(uint*)(file + 28) = 0x100 | 0x10000000;                   // real time, event records
                *(delegate* unmanaged<byte*, void>*)(file + 424) = &OnEvent;
                *(nint*)(file + 440) = GCHandle.ToIntPtr(self);
                consumer = OpenTrace(file);
            }
            if (consumer == ulong.MaxValue) throw new System.ComponentModel.Win32Exception();
        }
        catch
        {
            Control(session);
            self.Free();
            throw;
        }
        pump = new Thread(() => { var handle = consumer; _ = ProcessTrace(&handle, 1, 0, 0); }) { IsBackground = true, Name = "file trace" };
        pump.Start();
    }

    private static byte* Properties()
    {
        const int size = 120 + 256;                                         // EVENT_TRACE_PROPERTIES, 64-bit, and room for the name
        var p = (byte*)NativeMemory.AllocZeroed(size);
        *(uint*)p = size;
        *(uint*)(p + 40) = 1;                                               // clock: performance counter
        *(uint*)(p + 44) = 0x20000;                                         // WNODE_FLAG_TRACED_GUID
        *(uint*)(p + 48) = 128;                                             // KB per buffer
        *(uint*)(p + 52) = 16;
        *(uint*)(p + 56) = 128;
        *(uint*)(p + 64) = 0x100;                                           // real time
        *(uint*)(p + 68) = 1;                                               // flush every second
        *(uint*)(p + 116) = 120;                                            // where the name goes
        return p;
    }

    private void Enable(Guid provider, ulong keywords) => Check(EnableTraceEx2(session, &provider, 1, 4, keywords, 0, 0, 0));

    private static void Check(uint error) { if (error != 0) throw new System.ComponentModel.Win32Exception((int)error); }

    private static void Control(ulong session)
    {
        var properties = Properties();
        fixed (char* name = SessionName) _ = ControlTrace(session, session == 0 ? name : null, properties, 1);      // stop
        NativeMemory.Free(properties);
    }

    [UnmanagedCallersOnly]
    private static void OnEvent(byte* record)
    {
        try
        {
            if (GCHandle.FromIntPtr(*(nint*)(record + 104)).Target is FileTrace trace) trace.Handle(record);
        }
        catch (Exception) { /* must not reach the caller, which is Windows */ }
    }

    private void Handle(byte* record)
    {
        var process = *(int*)(record + 12);
        var provider = Unsafe.ReadUnaligned<Guid>(record + 24);
        int id = *(ushort*)(record + 40), version = record[42];
        var data = new ReadOnlySpan<byte>(*(byte**)(record + 96), *(ushort*)(record + 86));
        if (provider == TraceEvents.Network)
        {
            if (TraceEvents.Sent(id, data) is { } s) sent(s.Process, s.Bytes);
        }
        else if (id == 12)
        {
            if (process == Environment.ProcessId || TraceEvents.Opened(version, data) is not { } opened) return;
            open.Remove(opened.File);                                       // Windows reuses these numbers
            if (!wanted(opened.Name) || DevicePaths.ToDrive(opened.Name) is not { } path) return;
            if (open.Count >= MaxOpen) open.Clear();
            open[opened.File] = (process, path);
        }
        else if (id == 15 && TraceEvents.Read(version, data) is { } file && open.Remove(file, out var known)) read(known.Process, known.Path);
    }

    public void Dispose()
    {
        _ = CloseTrace(consumer);
        Control(session);
        if (pump.Join(5000)) self.Free(); else log("file trace: did not stop in time");
    }

    [LibraryImport("advapi32.dll", EntryPoint = "StartTraceW")]
    private static partial uint StartTrace(ulong* session, char* name, byte* properties);

    [LibraryImport("advapi32.dll", EntryPoint = "ControlTraceW")]
    private static partial uint ControlTrace(ulong session, char* name, byte* properties, uint code);

    [LibraryImport("advapi32.dll")]
    private static partial uint EnableTraceEx2(ulong session, Guid* provider, uint code, byte level, ulong any, ulong all, uint timeout, nint parameters);

    [LibraryImport("advapi32.dll", EntryPoint = "OpenTraceW", SetLastError = true)]
    private static partial ulong OpenTrace(byte* file);

    [LibraryImport("advapi32.dll")]
    private static partial uint ProcessTrace(ulong* handles, uint count, nint start, nint end);

    [LibraryImport("advapi32.dll")]
    private static partial uint CloseTrace(ulong handle);
}
