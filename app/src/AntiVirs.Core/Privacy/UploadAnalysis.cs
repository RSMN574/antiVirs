using AntiVirs.Core.Storage;

namespace AntiVirs.Core.Privacy;

public enum PrivacyLevel { Notice, Warning }

/// <param name="Files">Names of the documents that were read, newest first. Kept in memory only.</param>
public sealed record UploadFinding(
    string Program, string Name, string Signer, bool Trusted, int Documents, IReadOnlyList<string> Files, bool Secrets,
    long Sent, PrivacyLevel Level, DateTimeOffset Time)
{
    public string Title => Secrets
        ? $"{Name} 讀取了{DocumentRules.SecretNames}"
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
        /// <summary>A document that stays open is seen again at every look, so both times are needed.</summary>
        public readonly Dictionary<string, (DateTimeOffset First, DateTimeOffset Last)> Documents = new(PathRules.Comparer);
        public readonly List<(DateTimeOffset Start, DateTimeOffset End, long Bytes)> Sent = [];
        /// <summary>What is sent after the first document must not be added to what was sent before it.</summary>
        public bool Separate;
        public DateTimeOffset? Secrets;
        public UploadFinding? Reported;
    }

    private readonly Dictionary<string, Activity> programs = new(PathRules.Comparer);
    private readonly Lock gate = new();

    /// <param name="since">When open files are only looked at now and then: the look before. The file may have been open since.</param>
    public void Read(string program, string file, DateTimeOffset now, DateTimeOffset? since = null)
    {
        var interest = DocumentRules.Classify(program, file);
        if (interest == FileInterest.None) return;
        lock (gate)
        {
            var activity = Get(program);
            if (interest == FileInterest.Secret) activity.Secrets = now;
            else if (activity.Documents.TryGetValue(file, out var seen)) activity.Documents[file] = (seen.First, now);
            else if (activity.Documents.Count < 5000)
            {
                activity.Separate |= activity.Documents.Count == 0;
                activity.Documents[file] = (since ?? now, now);
            }
        }
    }

    public void Sent(string program, long bytes, DateTimeOffset now)
    {
        lock (gate)
        {
            var activity = Get(program);
            var sent = activity.Sent;
            // One entry for each few seconds is enough, however many packets there are.
            if (!activity.Separate && sent.Count > 0 && now - sent[^1].Start < TimeSpan.FromSeconds(5)) sent[^1] = (sent[^1].Start, now, sent[^1].Bytes + bytes);
            else sent.Add((now, now, bytes));
            activity.Separate = false;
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
                foreach (var old in activity.Documents.Where(d => d.Value.Last < since).Select(d => d.Key).ToList()) activity.Documents.Remove(old);
                activity.Sent.RemoveAll(s => s.End < since);
                if (activity.Secrets < since) activity.Secrets = null;
                if (activity.Documents.Count == 0 && activity.Sent.Count == 0 && activity.Secrets is null)
                {
                    programs.Remove(program);
                    continue;
                }
                // Data sent before the first document was read cannot contain it. The counters lag a little.
                var firstRead = activity.Documents.Count > 0 ? activity.Documents.Values.Min(d => d.First) : now;
                var bytes = activity.Sent.Where(s => s.End >= firstRead).Sum(s => s.Bytes);
                if (activity.Secrets is null && (activity.Documents.Count == 0 || bytes < WarningBytes)) continue;

                var trust = trustOf(program);
                var doubtful = !trust.Trusted || DocumentRules.IsScriptHost(program);
                var level = activity.Secrets is not null ? (doubtful ? PrivacyLevel.Warning : PrivacyLevel.Notice)
                    : doubtful && activity.Documents.Count >= ManyDocuments ? PrivacyLevel.Warning
                    : bytes >= NoticeBytes ? PrivacyLevel.Notice : (PrivacyLevel?)null;
                if (level is null) continue;
                var finding = new UploadFinding(program, trust.Name, trust.Signer, trust.Trusted, activity.Documents.Count,
                    [.. activity.Documents.OrderByDescending(d => d.Value.Last).Take(50).Select(d => d.Key)], activity.Secrets is not null, bytes, level.Value, now);
                if (activity.Reported is { } before && before.Level >= finding.Level && before.Secrets == finding.Secrets
                    && finding.Documents <= before.Documents && finding.Sent < before.Sent * 2) continue;
                activity.Reported = finding;
                findings.Add(finding);
            }
        }
        return findings;
    }
}
