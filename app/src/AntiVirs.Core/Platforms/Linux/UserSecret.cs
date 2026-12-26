namespace AntiVirs.Core.Storage;

/// <summary>
/// Keys on disk. Linux has no counterpart to DPAPI that works in every desktop, so what protects them is the file
/// permission: only this user can read the data folder. They are not encrypted, and the app says so.
/// </summary>
public static class UserSecret
{
    public static byte[] Protect(byte[] secret) => secret;
    public static byte[] Unprotect(byte[] stored) => stored;
}
