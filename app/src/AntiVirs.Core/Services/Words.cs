using AntiVirs.Core.Privacy;
using AntiVirs.Core.Scanning;
using AntiVirs.Core.Vulnerabilities;

namespace AntiVirs.Core.Services;

/// <summary>The words shown for values, the same in every app.</summary>
public static class Words
{
    public static string For(object? value, string? detail = null) => (value, detail) switch
    {
        (Verdict v, _) => v == Verdict.Malicious ? "惡意" : "可疑",
        (Priority p, _) => p switch { Priority.Exploited => "已遭利用", Priority.High => "高風險", Priority.Medium => "中風險", _ => "低風險" },
        (PrivacyLevel level, _) => level == PrivacyLevel.Warning ? "請確認" : "一般",
        (UploadFinding f, "files") => (f.Trusted ? FileTrust.Origin(f.Signer) : FileTrust.Doubt)
            + (f.Files.Count == 0 ? "" : "\n" + string.Join("、", f.Files.Take(6).Select(Path.GetFileName)) + (f.Documents > 6 ? $"，以及另外 {f.Documents - 6} 份" : "")),
        (IEnumerable<string> lines, _) => string.Join("\n", lines.Select(l => "• " + l)),
        (DateTimeOffset time, _) => time.ToLocalTime().ToString("yyyy-MM-dd HH:mm"),
        (long size, "size") => size switch { >= 1 << 30 => $"{size / 1073741824.0:0.0} GB", >= 1 << 20 => $"{size / 1048576.0:0.0} MB", >= 1024 => $"{size / 1024.0:0} KB", _ => $"{size} 位元組" },
        (double score, "cvss") => $"CVSS {score:0.0}",
        (double epss, "epss") => $"利用機率 {epss:P1}",
        (null, "cvss") => "CVSS 未評分",
        _ => value?.ToString() ?? "",
    };

    public static string ModeName(ScanMode mode) => mode switch { ScanMode.Quick => "快速掃描", ScanMode.Full => "完整掃描", _ => "自訂掃描" };

    public static string Of(ScanSummary summary)
    {
        var skipped = summary.Skipped.Values.Sum();
        return $"{ModeName(summary.Mode)}{(summary.Cancelled ? "已停止" : "完成")}：看過 {summary.Seen:N0} 個檔案，檢查了其中 {summary.Checked:N0} 個程式、腳本與文件，花了 {summary.Duration:hh\\:mm\\:ss}。"
            + (summary.Detections.Count == 0 ? "沒有發現已知的威脅。" : $"發現 {summary.Detections.Count} 個項目。")
            + (skipped > 0 ? $"\n有 {skipped:N0} 個檔案沒有檢查：{string.Join("、", summary.Skipped.OrderByDescending(p => p.Value).Take(3).Select(p => $"{p.Key} {p.Value}"))}。" : "")
            + (summary.EngineNote.Length > 0 ? $"\n{summary.EngineNote}。" : "");
    }

    public static string Of(ScanProgress p) => $"{p.Stage}：看過 {p.Seen:N0} 個檔案，檢查了 {p.Checked:N0} 個，發現 {p.Found} 個";
}
