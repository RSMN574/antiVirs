using System.Globalization;
using AntiVirs.Core.Privacy;
using AntiVirs.Core.Scanning;
using AntiVirs.Core.Vulnerabilities;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Data.Converters;
using Avalonia.Media;

namespace AntiVirs.Desktop;

/// <summary>Severity to colour: a fill by default, or a text colour that fits the theme with the parameter "text".</summary>
public sealed class SeverityBrushConverter : IValueConverter
{
    public object? Convert(object? value, Type target, object? parameter, CultureInfo culture)
    {
        var name = value switch
        {
            Verdict.Malicious or Priority.Exploited or Tone.Danger => "Danger",
            Verdict.Suspicious or Priority.High or PrivacyLevel.Warning or Tone.Warning => "Warning",
            Tone.Good => "Good",
            _ => "Quiet",
        };
        return App.Brush(parameter as string == "text" ? name + "Text" : name);
    }

    public object ConvertBack(object? value, Type target, object? parameter, CultureInfo culture) => throw new NotSupportedException();
}

/// <summary>Values to the words shown in the UI, and sensors to their icon.</summary>
public sealed class TextConverter : IValueConverter
{
    public object? Convert(object? value, Type target, object? parameter, CultureInfo culture) => value is Sensor sensor
        ? App.Icon(sensor switch { Sensor.Camera => "Camera", Sensor.Microphone => "Microphone", _ => "Screen" })
        : Words.For(value, parameter as string);

    public object ConvertBack(object? value, Type target, object? parameter, CultureInfo culture) => throw new NotSupportedException();
}
