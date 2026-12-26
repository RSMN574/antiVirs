using System.Diagnostics;
using System.Formats.Tar;
using System.IO.Compression;
using AntiVirs.Core.Storage;

namespace AntiVirs.Core.Scanning;

public sealed partial class FileScanner
{
    /// <summary>tar, gzip and Debian packages. Null for everything else.</summary>
    private static IEnumerable<ArchiveEntry>? NativeArchive(Subject subject)
    {
        var name = subject.Name.ToLowerInvariant();
        if (name.EndsWith(".deb")) return subject.Inner is null ? DebianEntries(subject.Path) : throw new NotSupportedException();
        if (name.EndsWith(".tar")) return TarEntries(AsStream(subject.Content));
        if (name.EndsWith(".tar.gz") || name.EndsWith(".tgz")) return TarEntries(new GZipStream(AsStream(subject.Content), CompressionMode.Decompress));
        if (name.EndsWith(".gz")) return [new(Path.GetFileNameWithoutExtension(subject.Name), -1, false, () => new GZipStream(AsStream(subject.Content), CompressionMode.Decompress))];
        return null;
    }

    private static IEnumerable<ArchiveEntry> TarEntries(Stream source)
    {
        using var limited = new LimitedStream(source, MaxUnpacked);
        using var reader = new TarReader(limited);
        while (reader.GetNextEntry() is { } entry)
            if (entry.EntryType is TarEntryType.RegularFile or TarEntryType.V7RegularFile && entry.DataStream is { } data)
                yield return new(entry.Name, entry.Length, false, () => data);
    }

    /// <summary>The scripts that run during installation, then the files. dpkg-deb only unpacks here; nothing is installed.</summary>
    private static IEnumerable<ArchiveEntry> DebianEntries(string path)
    {
        if (Tool.Find("dpkg-deb") is not { } program) throw new NotSupportedException();
        foreach (var part in new[] { "--ctrl-tarfile", "--fsys-tarfile" })
        {
            using var process = Process.Start(Tool.Command(program, [part, path]))!;
            try
            {
                process.ErrorDataReceived += (_, _) => { };
                process.BeginErrorReadLine();
                foreach (var entry in TarEntries(process.StandardOutput.BaseStream)) yield return entry;
            }
            finally { try { if (!process.HasExited) process.Kill(); } catch (InvalidOperationException) { } }
        }
    }

    private const long MaxUnpacked = 2L << 30;

    /// <summary>A small archive can unpack to a huge stream, and even skipping over it takes time.</summary>
    private sealed class LimitedStream(Stream inner, long limit) : Stream
    {
        private long left = limit;
        public override int Read(Span<byte> buffer)
        {
            var read = inner.Read(buffer);
            return (left -= read) >= 0 ? read : throw new InvalidDataException(TooMuch);
        }
        public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        protected override void Dispose(bool disposing) { if (disposing) inner.Dispose(); }
    }
}
