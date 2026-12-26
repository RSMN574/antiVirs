using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;
using AntiVirs.Core.Scanning;

namespace AntiVirs.Core.Privacy;

/// <summary>
/// Bytes each program sent, asked from the kernel for every open TCP connection. Connections that open and close
/// between two looks are missed, and so is UDP, which HTTP/3 uses.
/// </summary>
public sealed unsafe partial class UploadCounter
{
    /// <summary>How often it is worth asking.</summary>
    public static readonly TimeSpan Interval = TimeSpan.FromSeconds(2);

    internal readonly record struct Connection(uint Inode, IPAddress Remote, long Sent);

    private Dictionary<uint, long>? last;

    /// <summary>Bytes sent since the previous call, by program path.</summary>
    public Task<IReadOnlyDictionary<string, long>> NextAsync() => Task.Run(Next);

    private IReadOnlyDictionary<string, long> Next()
    {
        var now = new Dictionary<uint, long>();
        foreach (var c in Connections())
            if (c.Inode != 0 && !IPAddress.IsLoopback(c.Remote.IsIPv4MappedToIPv6 ? c.Remote.MapToIPv4() : c.Remote)) now[c.Inode] = c.Sent;
        var more = last is null ? [] : now.Select(n => (Inode: n.Key, Bytes: n.Value - last.GetValueOrDefault(n.Key))).Where(n => n.Bytes > 0).ToDictionary(n => n.Inode, n => n.Bytes);
        last = now;
        var sent = new Dictionary<string, long>(StringComparer.Ordinal);
        if (more.Count == 0) return sent;
        foreach (var id in ScanTargets.ProcessIds())
        {
            if (id == Environment.ProcessId) continue;
            string? program = null;
            foreach (var (_, target) in OpenFiles.Links(id))
            {
                if (!target.StartsWith("socket:[", StringComparison.Ordinal) || !uint.TryParse(target.AsSpan(8, target.Length - 9), out var inode) || !more.TryGetValue(inode, out var bytes)) continue;
                program ??= ScanTargets.ProcessPath(id);
                if (program is null) break;
                sent[program] = sent.GetValueOrDefault(program) + bytes;
                more.Remove(inode);                                         // shared with child processes: count it once
            }
        }
        return sent;
    }

    internal static List<Connection> Connections()
    {
        var list = new List<Connection>();
        var netlink = socket(16, 3 | 0x80000, 4);                           // AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_SOCK_DIAG
        if (netlink < 0) return list;
        try
        {
            var wait = stackalloc long[2] { 2, 0 };
            _ = setsockopt(netlink, 1, 20, wait, 16);                       // give up after two seconds
            Span<byte> request = stackalloc byte[72];
            foreach (byte family in (byte[])[2, 10])
            {
                request.Clear();
                BinaryPrimitives.WriteInt32LittleEndian(request, 72);
                BinaryPrimitives.WriteInt16LittleEndian(request[4..], 20);   // SOCK_DIAG_BY_FAMILY
                BinaryPrimitives.WriteInt16LittleEndian(request[6..], 0x301);// request, dump
                request[16] = family;
                request[17] = 6;                                            // TCP
                request[18] = 2;                                            // with struct tcp_info
                BinaryPrimitives.WriteUInt32LittleEndian(request[20..], 0xFFF & ~(1u << 10));                       // every state but listening
                fixed (byte* p = request) if (send(netlink, p, 72, 0) != 72) return list;
                if (!Receive(netlink, list)) return list;
            }
        }
        finally { _ = close(netlink); }
        return list;
    }

    private static bool Receive(int netlink, List<Connection> list)
    {
        var buffer = new byte[256 << 10];
        while (true)
        {
            nint length;
            fixed (byte* p = buffer) length = recv(netlink, p, (nuint)buffer.Length, 0);
            if (length <= 0) return false;
            if (Parse(buffer.AsSpan(0, (int)length), list)) return true;
        }
    }

    /// <summary>True once the last message has arrived.</summary>
    internal static bool Parse(ReadOnlySpan<byte> data, List<Connection> list)
    {
        while (data.Length >= 16)
        {
            var size = BinaryPrimitives.ReadInt32LittleEndian(data);
            var type = BinaryPrimitives.ReadUInt16LittleEndian(data[4..]);
            if (type is 2 or 3 || size < 16 || size > data.Length) return true;                                     // error, done
            var message = data[16..size];
            if (message.Length >= 72)
            {
                // struct inet_diag_msg: family, state, timer, retrans, ports, source, destination, …, inode
                var remote = new IPAddress(message.Slice(24, message[0] == 2 ? 4 : 16));
                var inode = BinaryPrimitives.ReadUInt32LittleEndian(message[68..]);
                for (var rest = message[72..]; rest.Length >= 4;)
                {
                    int length = BinaryPrimitives.ReadUInt16LittleEndian(rest);
                    if (length < 4 || length > rest.Length) break;
                    // tcpi_bytes_sent includes repeats; tcpi_bytes_acked is what arrived. Old kernels have only the second.
                    if (BinaryPrimitives.ReadUInt16LittleEndian(rest[2..]) == 2 && length >= 4 + 128)
                        list.Add(new(inode, remote, (long)BinaryPrimitives.ReadUInt64LittleEndian(rest[(4 + 120)..])));
                    rest = rest[Math.Min(rest.Length, (length + 3) & ~3)..];
                }
            }
            data = data[Math.Min(data.Length, (size + 3) & ~3)..];
        }
        return false;
    }

    private const string C = "libc.so.6";
    [LibraryImport(C)] private static partial int socket(int domain, int type, int protocol);
    [LibraryImport(C)] private static partial int setsockopt(int socket, int level, int name, void* value, uint size);
    [LibraryImport(C)] private static partial nint send(int socket, byte* data, nuint size, int flags);
    [LibraryImport(C)] private static partial nint recv(int socket, byte* data, nuint size, int flags);
    [LibraryImport(C)] private static partial int close(int file);
}
