using System.Buffers;
using System.IO.Compression;
using System.Security.Cryptography;
using AntiVirs.Core.Storage;

namespace AntiVirs.Core.Scanning;

/// <summary>Checks a single file. Thread-safe. Never changes anything.</summary>
public sealed partial class FileScanner(HashStore hashes, AllowList allowed, Settings settings, AppData data, IContentEngine? engine = null) : IDisposable
{
    private const int WholeFileLimit = 64 << 20;    // larger files are hashed from disk
    private const int ContentLimit = 16 << 20;      // rules look at the first 16 MB
    private const int MaxEntries = 2000;
    private const long MaxEntryBytes = 64L << 20;
    private const long MaxArchiveBytes = 256L << 20;
    private const int MaxDepth = 2;
    private const string TooMuch = "壓縮檔內容太多，只檢查了一部分";

    private volatile RuleSet rules = RuleSet.Bundled();

    public RuleSet Rules { get => rules; set => rules = value; }

    public FileScanResult Scan(string path, CancellationToken cancel = default)
    {
        try
        {
            path = Path.GetFullPath(path);
            var attributes = File.GetAttributes(path);
            if (attributes.HasFlag(FileAttributes.Directory) || PathRules.IsSecretStore(path) || FileKinds.NotWorthOpening(path)) return FileScanResult.NotRelevant;
            if (PathRules.IsUnder(path, data.QuarantineDirectory) || settings.IsExcluded(path)) return FileScanResult.NotRelevant;
            if (PathRules.IsCloudOnly(attributes)) return FileScanResult.Skip("檔案只在雲端");

            using var file = SafeFile.OpenRead(path, out var skip);
            if (file is null) return skip is null ? FileScanResult.NotRelevant : FileScanResult.Skip(skip);
            var length = file.Length;
            if (length == 0) return FileScanResult.NotRelevant;

            Span<byte> head = stackalloc byte[64];
            head = head[..file.ReadAtLeast(head, head.Length, throwOnEndOfStream: false)];
            if (FileKinds.Detect(path, head) == FileKind.Other && FileKinds.FromName(path) == FileKind.Other)
                return FileScanResult.NotRelevant;
            file.Position = 0;

            string sha256;
            var size = (int)Math.Min(length, length <= WholeFileLimit ? WholeFileLimit : ContentLimit);
            var buffer = ArrayPool<byte>.Shared.Rent(size);
            try
            {
                var read = file.ReadAtLeast(buffer.AsSpan(0, size), size, throwOnEndOfStream: false);
                var content = buffer.AsMemory(0, read);
                if (length <= WholeFileLimit) sha256 = Convert.ToHexStringLower(SHA256.HashData(content.Span));
                else
                {
                    using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                    hash.AppendData(content.Span);
                    var chunk = ArrayPool<byte>.Shared.Rent(1 << 20);
                    try
                    {
                        while (file.Read(chunk) is > 0 and var n)
                        {
                            cancel.ThrowIfCancellationRequested();
                            hash.AppendData(chunk, 0, n);
                        }
                    }
                    finally { ArrayPool<byte>.Shared.Return(chunk); }
                    sha256 = Convert.ToHexStringLower(hash.GetHashAndReset());
                }
                return Inspect(new Subject(path, null, sha256, length, content, 0), new Budget(), cancel);
            }
            finally { ArrayPool<byte>.Shared.Return(buffer); }
        }
        catch (IOException e) when ((e.HResult & 0xFFFF) is 225 or 226)     // ERROR_VIRUS_INFECTED, ERROR_VIRUS_DELETED
        {
            return FileScanResult.Hit(new Detection(path, null, "", 0, Verdict.Malicious, "Defender 已攔截", "Microsoft Defender", 100,
                ["Defender 判定為惡意並拒絕開啟此檔案"], ""));
        }
        // .NET shows bytes that are not valid text as U+FFFD, and then cannot find the file by that name.
        catch (FileNotFoundException) { return path.Contains('\uFFFD') ? FileScanResult.Skip("檔名含有無法辨識的字元") : FileScanResult.NotRelevant; }
        catch (DirectoryNotFoundException) { return FileScanResult.NotRelevant; }
        catch (UnauthorizedAccessException) { return FileScanResult.Skip("沒有讀取權限"); }
        catch (OutOfMemoryException) { return FileScanResult.Skip("記憶體不足，未檢查"); }      // one big archive must not end the monitoring
        catch (Exception e) when (e is IOException or NotSupportedException or ArgumentException) { return FileScanResult.Skip("無法讀取：" + e.Message); }
    }

    private sealed record Subject(string Path, string? Inner, string Sha256, long Length, ReadOnlyMemory<byte> Content, int Depth)
    {
        public string Name => Inner ?? Path;
    }

    private sealed class Budget { public int Entries = MaxEntries; public long Bytes = MaxArchiveBytes; }

    private FileScanResult Inspect(Subject subject, Budget budget, CancellationToken cancel)
    {
        cancel.ThrowIfCancellationRequested();
        if (allowed.Contains(subject.Sha256)) return FileScanResult.Allowed;
        if (hashes.Find(subject.Sha256) is { } malware)
            return Hit(subject, Verdict.Malicious, malware, "已知惡意程式特徵碼", 100, ["SHA-256 與已知惡意程式相同"], "");

        var content = subject.Content.Span;
        var kind = FileKinds.Detect(subject.Name, content[..Math.Min(64, content.Length)]);

        var signature = subject.Inner is null && kind is FileKind.Pe or FileKind.Script or FileKind.Package or FileKind.Elf or FileKind.Launcher
            ? FileTrust.Check(subject.Path)
            : SignatureInfo.Unknown;
        if (signature.IsValid) return FileScanResult.Clean;

        if (kind != FileKind.Archive && content.Length <= ContentLimit * 2 && !IsLibraryCode(subject.Path)
            && engine?.IsMalware(content, Path.GetFileName(subject.Name)) == true)
            return Hit(subject, Verdict.Malicious, "Windows 防毒引擎偵測", "AMSI", 100, ["Windows 目前使用的防毒引擎判定為惡意"], signature.Signer);

        var found = new List<RuleSet.Match>();
        if (kind is FileKind.Pe or FileKind.Script or FileKind.Shortcut or FileKind.Elf or FileKind.Launcher)
            found.AddRange(rules.Test(kind, RuleSet.ToSearchText(content[..Math.Min(content.Length, ContentLimit)])));
        if (found.Find(m => m.Malicious) is { } certain)
            return Hit(subject, Verdict.Malicious, certain.Name, "內容規則 " + certain.Id, 100, [certain.Name], signature.Signer);

        var pe = kind == FileKind.Pe ? PeAnalysis.Read(content) : PeFacts.Invalid;
        var signals = Heuristics.Inspect(subject.Inner ?? subject.Path, kind, signature, pe, content, SafeFile.FromInternet(subject.Path));
        signals.AddRange(found.Select(m => new Signal(m.Id, m.Score, m.Name)));
        if (Heuristics.IsSuspicious(signals))
        {
            var ordered = signals.OrderByDescending(s => s.Score).ToList();
            return Hit(subject, Verdict.Suspicious, Label(ordered[0]), "行為特徵", Math.Min(99, signals.Sum(s => s.Score)),
                [.. ordered.Select(s => s.Reason)], signature.Signer);
        }
        return kind == FileKind.Archive && subject.Depth < MaxDepth ? InspectArchive(subject, budget, cancel) : FileScanResult.Clean;
    }

    private FileScanResult InspectArchive(Subject subject, Budget budget, CancellationToken cancel)
    {
        if (subject.Length > subject.Content.Length) return FileScanResult.Skip("壓縮檔太大，只比對了特徵碼");
        try
        {
            string? skipped = null;
            foreach (var entry in NativeArchive(subject) ?? ZipEntries(subject.Content))
            {
                cancel.ThrowIfCancellationRequested();
                if (entry.Length == 0 || !FileKinds.MayMatter(entry.Path)) continue;
                if (entry.IsEncrypted) { skipped = "壓縮檔有密碼，無法檢查內容"; continue; }
                if (--budget.Entries < 0 || budget.Bytes <= 0) return FileScanResult.Skip(TooMuch);
                var bytes = ReadLimited(entry, Math.Min(MaxEntryBytes, budget.Bytes));
                if (bytes is null) { budget.Bytes -= MaxEntryBytes; skipped = "壓縮檔內有過大的檔案，未檢查"; continue; }
                budget.Bytes -= bytes.Length;
                var inner = subject.Inner is null ? entry.Path : subject.Inner + " › " + entry.Path;
                var result = Inspect(new Subject(subject.Path, inner, Convert.ToHexStringLower(SHA256.HashData(bytes)), bytes.Length, bytes, subject.Depth + 1), budget, cancel);
                if (result.Outcome == FileOutcome.Detected) return result;
                skipped ??= result.SkipReason;
            }
            return skipped is null ? FileScanResult.Clean : FileScanResult.Skip(skipped);
        }
        catch (Exception e) when (e is InvalidDataException or IOException or NotSupportedException or ArgumentException)
        {
            return FileScanResult.Skip(e.Message == TooMuch ? TooMuch : "壓縮檔損壞或格式不支援");
        }
    }

    /// <param name="Length">Below zero when the archive does not say.</param>
    private sealed record ArchiveEntry(string Path, long Length, bool IsEncrypted, Func<Stream> Open);

    private static Stream AsStream(ReadOnlyMemory<byte> content) =>
        System.Runtime.InteropServices.MemoryMarshal.TryGetArray(content, out var bytes)
            ? new MemoryStream(bytes.Array!, bytes.Offset, bytes.Count, writable: false)
            : new MemoryStream(content.ToArray(), writable: false);

    private static IEnumerable<ArchiveEntry> ZipEntries(ReadOnlyMemory<byte> content)
    {
        using var stream = AsStream(content);
        using var archive = new ZipArchive(stream, ZipArchiveMode.Read);
        foreach (var entry in archive.Entries) yield return new(entry.FullName, entry.Length, entry.IsEncrypted, entry.Open);
    }

    /// <summary>The size in the zip header can lie, so count while reading. Null when over the limit.</summary>
    private static byte[]? ReadLimited(ArchiveEntry entry, long limit)
    {
        if (entry.Length > limit) return null;
        using var source = entry.Open();
        using var copy = new MemoryStream((int)Math.Max(0, entry.Length));
        var buffer = new byte[81920];
        int read;
        while ((read = source.Read(buffer)) > 0)
        {
            if (copy.Length + read > limit) return null;
            copy.Write(buffer, 0, read);
        }
        return copy.Length == copy.Capacity ? copy.GetBuffer() : copy.ToArray();
    }

    private static FileScanResult Hit(Subject s, Verdict verdict, string name, string source, int score, IReadOnlyList<string> reasons, string signer) =>
        FileScanResult.Hit(new Detection(s.Path, s.Inner, s.Sha256, s.Length, verdict, name, source, score, reasons, signer));

    private static string Label(Signal strongest) => strongest.Group switch
    {
        "disguise" => "偽裝的檔案",
        "masquerade" => "冒充系統程式",
        "signature" => "簽章遭竄改的程式",
        _ => strongest.Reason,
    };

    /// <summary>Installed packages hold hundreds of thousands of small scripts. Rules and hashes still apply to them.</summary>
    private static bool IsLibraryCode(string path) =>
        path.Contains(@"\node_modules\", StringComparison.OrdinalIgnoreCase) || path.Contains(@"\site-packages\", StringComparison.OrdinalIgnoreCase);

    public void Dispose() => engine?.Dispose();
}
