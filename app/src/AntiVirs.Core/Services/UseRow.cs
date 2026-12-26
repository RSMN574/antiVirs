using AntiVirs.Core.Privacy;
using AntiVirs.Core.Scanning;

namespace AntiVirs.Core.Services;

/// <summary>One line of the camera, microphone and location list.</summary>
public sealed record UseRow(SensorUse Use, ProgramTrust Trust)
{
    public string Name => Trust.Name;
    public bool Unsigned => !Trust.Trusted;
    public Sensor Sensor => Use.Sensor;
    public string Detail => $"{SensorName(Use.Sensor)} · {(Use.Packaged ? "Microsoft Store 或系統應用程式" : Use.App)}";
    public string NowText => $"{SensorName(Use.Sensor)}：{Name}，{Use.Started.ToLocalTime():HH:mm} 開始{(Unsigned ? $"（{FileTrust.ShortDoubt}）" : "")}";
    public string When => Use.InUse ? "使用中" : Use.Started.ToLocalTime().ToString("yyyy-MM-dd HH:mm") + Length;

    private string Length => (Use.Stopped!.Value - Use.Started) switch
    {
        { TotalSeconds: < 1 } => "", { TotalMinutes: < 1 } t => $"，{t.TotalSeconds:0} 秒", { TotalHours: < 1 } t => $"，{t.TotalMinutes:0} 分鐘", var t => $"，{t.TotalHours:0.#} 小時",
    };

    public static string SensorName(Sensor sensor) => sensor switch
    {
        Sensor.Camera => "相機", Sensor.Microphone => "麥克風", Sensor.Location => "位置", Sensor.Screen => "擷取螢幕", _ => "聯絡人",
    };
}
