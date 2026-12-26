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

/// <summary>Values to the words shown in the UI, and sensors to their icon.</summary>
public sealed class TextConverter : IValueConverter
{
    public object Convert(object? value, Type target, object? parameter, CultureInfo culture) => value switch
    {
        Sensor.Camera => "\uE722", Sensor.Microphone => "\uE720", Sensor.Location => "\uE707", Sensor.Screen => "\uE7F4", Sensor => "\uE77B",
        _ => Words.For(value, parameter as string),
    };

    public object ConvertBack(object? value, Type target, object? parameter, CultureInfo culture) => throw new NotSupportedException();
}
