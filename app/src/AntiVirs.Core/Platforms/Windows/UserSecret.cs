using System.Security.Cryptography;

namespace AntiVirs.Core.Storage;

/// <summary>Keys on disk, readable only by this Windows user (DPAPI).</summary>
public static class UserSecret
{
    public static byte[] Protect(byte[] secret) => ProtectedData.Protect(secret, null, DataProtectionScope.CurrentUser);
    public static byte[] Unprotect(byte[] stored) => ProtectedData.Unprotect(stored, null, DataProtectionScope.CurrentUser);
}
