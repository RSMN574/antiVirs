namespace AntiVirs.Core.Privacy;

public enum PrivacyLevel { Notice, Warning }

/// <param name="Files">Names of the documents that were read, newest first. Kept in memory only.</param>
public sealed record UploadFinding(
    string Program, string Name, string Signer, bool Trusted, int Documents, IReadOnlyList<string> Files, bool BrowserSecrets,
    long Sent, PrivacyLevel Level, DateTimeOffset Time)
{
    public string Title => BrowserSecrets
        ? $"{Name} 讀取了瀏覽器的密碼或 Cookie 檔案"
        : $"{Name} 讀取 {Documents} 份文件，同期間上傳 {Size(Sent)}";

    private static string Size(long bytes) => bytes >= 1 << 20 ? $"{bytes / 1048576.0:0.0} MB" : $"{Math.Max(1, bytes / 1024)} KB";
}

public sealed record ProgramTrust(string Name, string Signer, bool Trusted);

/// <summary>
/// Puts "read documents" and "sent data" together, per program. It cannot see what was sent, so it only
/// states that both happened in the same period.
/// </summary>
public sealed class UploadAnalysis(Func<string, ProgramTrust> trustOf)
{
    public static readonly TimeSpan Window = TimeSpan.FromMinutes(10);
    internal const int ManyDocuments = 5;
    internal const long NoticeBytes = 100 * 1024, WarningBytes = 20 * 1024;

    private sealed class Activity
    {
        public readonly Dictionary<string, DateTimeOffset> Documents = new(StringComparer.OrdinalIgnoreCase);
        public readonly List<(DateTimeOffset Time, long Bytes)> Sent = [];
        public DateTimeOffset? Secrets;
        public UploadFinding? Reported;
    }

    private readonly Dictionary<string, Activity> programs = new(StringComparer.OrdinalIgnoreCase);
    private readonly Lock gate = new();

    public void Read(string program, string file, DateTimeOffset now)
    {
        var interest = DocumentRules.Classify(program, file);
        if (interest == FileInterest.None) return;
        lock (gate)
        {
            var activity = Get(program);
            if (interest == FileInterest.BrowserSecret) activity.Secrets = now;
            else if (activity.Documents.Count < 5000 || activity.Documents.ContainsKey(file)) activity.Documents[file] = now;
        }
    }

    public void Sent(string program, long bytes, DateTimeOffset now)
    {
        lock (gate)
        {
            var sent = Get(program).Sent;
            // One entry for each few seconds is enough, however many packets there are.
            if (sent.Count > 0 && now - sent[^1].Time < TimeSpan.FromSeconds(5)) sent[^1] = (sent[^1].Time, sent[^1].Bytes + bytes);
            else sent.Add((now, bytes));
        }
    }

    private Activity Get(string program) => programs.TryGetValue(program, out var a) ? a : programs[program] = new();

    /// <summary>Findings that are new, or worse than what was reported before.</summary>
    public IReadOnlyList<UploadFinding> Evaluate(DateTimeOffset now)
    {
        var findings = new List<UploadFinding>();
        lock (gate)
        {
            foreach (var (program, activity) in programs.ToList())
            {
                var since = now - Window;
                foreach (var old in activity.Documents.Where(d => d.Value < since).Select(d => d.Key).ToList()) activity.Documents.Remove(old);
                activity.Sent.RemoveAll(s => s.Time < since);
                if (activity.Secrets < since) activity.Secrets = null;
                if (activity.Documents.Count == 0 && activity.Sent.Count == 0 && activity.Secrets is null)
                {
                    programs.Remove(program);
                    continue;
                }
                // Data sent before the first document was read cannot contain it. The counters lag a little.
                var firstRead = activity.Documents.Count > 0 ? activity.Documents.Values.Min() : now;
                var bytes = activity.Sent.Where(s => s.Time >= firstRead).Sum(s => s.Bytes);
                if (activity.Secrets is null && (activity.Documents.Count == 0 || bytes < WarningBytes)) continue;

                var trust = trustOf(program);
                var doubtful = !trust.Trusted || DocumentRules.IsScriptHost(program);
                var level = activity.Secrets is not null ? (doubtful ? PrivacyLevel.Warning : PrivacyLevel.Notice)
                    : doubtful && activity.Documents.Count >= ManyDocuments ? PrivacyLevel.Warning
                    : bytes >= NoticeBytes ? PrivacyLevel.Notice : (PrivacyLevel?)null;
                if (level is null) continue;
                var finding = new UploadFinding(program, trust.Name, trust.Signer, trust.Trusted, activity.Documents.Count,
                    [.. activity.Documents.OrderByDescending(d => d.Value).Take(50).Select(d => d.Key)], activity.Secrets is not null, bytes, level.Value, now);
                if (activity.Reported is { } before && before.Level >= finding.Level && before.BrowserSecrets == finding.BrowserSecrets
                    && finding.Documents <= before.Documents && finding.Sent < before.Sent * 2) continue;
                activity.Reported = finding;
                findings.Add(finding);
            }
        }
        return findings;
    }
}
