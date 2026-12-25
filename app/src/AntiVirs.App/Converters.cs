using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;
using AntiVirs.Core.Privacy;
using AntiVirs.Core.Scanning;
using AntiVirs.Core.Vulnerabilities;

namespace AntiVirs.App;

/// <summary>Severity to colour: a fill by default, or a theme-aware text colour with the parameter "text".</summary>
public sealed class SeverityBrushConverter : IValueConverter
{
    public object Convert(object? value, Type target, object? parameter, CultureInfo culture) 
    {
        var (fill, text) = value switch
        {
            Verdict.Malicious or Priority.Exploited => ("Danger", "SystemFillColorCriticalBrush"),
            Verdict.Suspicious or Priority.High or PrivacyLevel.Warning => ("Warning", "SystemFillColorCautionBrush"),
            _ => ("Quiet", "TextFillColorSecondaryBrush"),
        };
        var app = Application.Current;
        return parameter as string == "text" && app.TryFindResource(text) is Brush themed ? themed : (Brush)app.Resources[fill];
    }

    public object ConvertBack(object? value, Type target, object? parameter, CultureInfo culture) => throw new NotSupportedException();
}

/// <summary>Values to the words shown in the UI.</summary>
public sealed class TextConverter : IValueConverter
{
    public object Convert(object? value, Type target, object? parameter, CultureInfo culture) => (value, parameter) switch
    {
        (Verdict v, _) => v == Verdict.Malicious ? "惡意" : "可疑",
        (Priority p, _) => p switch { Priority.Exploited => "已遭利用", Priority.High => "高風險", Priority.Medium => "中風險", _ => "低風險" },
        (PrivacyLevel level, _) => level == PrivacyLevel.Warning ? "請確認" : "一般",
        (UploadFinding f, "files") => (f.Trusted ? $"簽署者：{f.Signer}" : "沒有有效的數位簽章")
            + (f.Files.Count == 0 ? "" : "\n" + string.Join("、", f.Files.Take(6).Select(System.IO.Path.GetFileName)) + (f.Documents > 6 ? $"，以及另外 {f.Documents - 6} 份" : "")),
        (IEnumerable<string> lines, _) => string.Join("\n", lines.Select(l => "• " + l)),
        (DateTimeOffset time, _) => time.ToLocalTime().ToString("yyyy-MM-dd HH:mm"),
        (long size, "size") => size switch { >= 1 << 30 => $"{size / 1073741824.0:0.0} GB", >= 1 << 20 => $"{size / 1048576.0:0.0} MB", >= 1024 => $"{size / 1024.0:0} KB", _ => $"{size} 位元組" },
        (double score, "cvss") => $"CVSS {score:0.0}",
        (double epss, "epss") => $"利用機率 {epss:P1}",
        (null, "cvss") => "CVSS 未評分",
        _ => value?.ToString() ?? "",
    };

    public object ConvertBack(object? value, Type target, object? parameter, CultureInfo culture) => throw new NotSupportedException();
}
