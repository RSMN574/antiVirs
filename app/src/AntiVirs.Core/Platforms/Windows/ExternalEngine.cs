using AntiVirs.Core.Services;

namespace AntiVirs.Core.Scanning;

/// <summary>The antivirus of the system, used in addition to our own checks. Report only.</summary>
public static class ExternalEngine
{
    public const string Name = "Microsoft Defender", ShortName = "Defender";
    public static bool Available => true;
    /// <summary>Ends the sentence "no tool can promise to find everything".</summary>
    public const string Reminder = "，請維持 Defender 開啟。";
    public static IContentEngine? Content() => new Amsi();
    public static EngineStatus Status() => Defender.Status();
    public static Task<EngineScan> ScanAsync(string path, CancellationToken cancel) => Defender.ScanAsync(path, cancel);

    /// <param name="status">Null while it is being read.</param>
    public static (string Text, Tone Tone) Describe(EngineStatus? status) => status switch
    {
        null => ("正在讀取…", Tone.Quiet),
        { ProtectionHealthy: true } d => ($"正常，病毒碼 {d.SignatureVersion}{(d.SignatureDate is { } date ? $"（{date:yyyy-MM-dd}）" : "")}", Tone.Good),
        { ProtectionHealthy: false } => ("需要注意，請開啟 Windows 安全性查看", Tone.Danger),
        _ => ("無法判斷狀態", Tone.Quiet),
    };
}
