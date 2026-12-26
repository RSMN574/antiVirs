namespace AntiVirs.Core.Scanning;

/// <summary>Packaged: belongs to an installed package and is unchanged. Weaker than a signature, because anyone can build a package.</summary>
public enum SignatureState { Unknown, Unsigned, Valid, Invalid, Untrusted, Packaged }

public sealed record SignatureInfo(SignatureState State, string Signer, string Organization = "")
{
    public static readonly SignatureInfo Unknown = new(SignatureState.Unknown, "");
    public bool IsValid => State == SignatureState.Valid;
    public bool IsMicrosoft => IsValid && Organization == "Microsoft Corporation";
    /// <summary>The origin is known. Used to decide how loudly to report something, never to skip a check.</summary>
    public bool IsTrusted => State is SignatureState.Valid or SignatureState.Packaged;
}
