namespace AntiVirs.Core.Scanning;

/// <summary>Where a program comes from. On Windows: its digital signature.</summary>
public static class FileTrust
{
    public const string Doubt = "沒有有效的數位簽章", ShortDoubt = "沒有簽章";

    public static SignatureInfo Check(string path) => Authenticode.Check(path);

    public static string Origin(string signer) => $"簽署者：{signer}";
}
