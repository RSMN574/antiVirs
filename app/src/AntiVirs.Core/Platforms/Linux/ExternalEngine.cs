using System.Globalization;
using System.Text;
using AntiVirs.Core.Services;
using AntiVirs.Core.Storage;

namespace AntiVirs.Core.Scanning;

/// <summary>ClamAV, when it is installed. Report only.</summary>
public static class ExternalEngine
{
    public const string Name = "ClamAV", ShortName = "ClamAV";
    public const string Reminder = "。";
    public static bool Available => Scanner is not null;
    private static string? Scanner => Tool.Find("clamscan") ?? Tool.Find("clamdscan");

    public static IContentEngine? Content() => null;

    public static EngineStatus Status()
    {
        if (!Available) return new(false, null, "", null);
        DateTimeOffset? newest = null;
        var version = "";
        Span<byte> head = stackalloc byte[512];
        foreach (var name in new[] { "daily.cld", "daily.cvd" })
        {
            try
            {
                using var file = File.OpenRead(Path.Combine("/var/lib/clamav", name));
                head.Clear();
                file.ReadAtLeast(head, 512, throwOnEndOfStream: false);
                if (Header(Encoding.ASCII.GetString(head)) is { } h && (newest is null || h.Date > newest)) (version, newest) = h;
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException) { }
        }
        return new(true, newest is null ? null : DateTimeOffset.Now - newest < TimeSpan.FromDays(7), version, newest);
    }

    /// <summary>"ClamAV-VDB:21 Feb 2024 04-20 -0500:27192:…"</summary>
    internal static (string Version, DateTimeOffset Date)? Header(string text)
    {
        var parts = text.Split(':');
        return parts.Length > 3 && parts[0] == "ClamAV-VDB"
            && DateTimeOffset.TryParseExact(parts[1], "dd MMM yyyy HH-mm zzz", CultureInfo.InvariantCulture, DateTimeStyles.None, out var date) ? (parts[2], date) : null;
    }

    public static async Task<EngineScan> ScanAsync(string path, CancellationToken cancel)
    {
        // The background service has the signatures loaded already. Without it every start takes many seconds.
        var service = File.Exists("/run/clamav/clamd.ctl") && Tool.Find("clamdscan") is not null;
        var result = service
            ? await Tool.RunAsync("clamdscan", ["--fdpass", "--infected", "--no-summary", path], TimeSpan.FromHours(2), cancel)
            : await Tool.RunAsync("clamscan", ["--recursive", "--infected", "--no-summary", path], TimeSpan.FromHours(2), cancel);
        return result is { } r ? new(r.Code is 0 or 1, Parse(r.Output)) : new(false, []);
    }

    internal static IReadOnlyList<(string Path, string Threat)> Parse(string output)
    {
        var threats = new List<(string, string)>();
        foreach (var line in output.Split('\n'))
        {
            if (!line.EndsWith(" FOUND", StringComparison.Ordinal)) continue;
            var cut = line.LastIndexOf(": ", StringComparison.Ordinal);
            if (cut > 0) threats.Add((line[..cut], line[(cut + 2)..^6]));
        }
        return threats;
    }

    /// <param name="status">Null while it is being read.</param>
    public static (string Text, Tone Tone) Describe(EngineStatus? status) => status switch
    {
        null => ("正在讀取…", Tone.Quiet),
        { Installed: false } => ("沒有安裝。antiVirs 只用自己的規則與特徵碼檢查；安裝 ClamAV 後會自動一起使用。", Tone.Quiet),
        { ProtectionHealthy: true } s => ($"已安裝，病毒碼 {s.SignatureVersion}（{s.SignatureDate:yyyy-MM-dd}），掃描時一起使用。", Tone.Good),
        { ProtectionHealthy: false } s => ($"病毒碼已超過 7 天沒有更新（{s.SignatureDate:yyyy-MM-dd}），請檢查 freshclam。", Tone.Warning),
        _ => ("已安裝，但無法讀取病毒碼的日期。", Tone.Quiet),
    };
}
