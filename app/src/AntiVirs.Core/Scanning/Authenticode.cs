using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32.SafeHandles;

namespace AntiVirs.Core.Scanning;

public enum SignatureState { Unknown, Unsigned, Valid, Invalid, Untrusted }

public sealed record SignatureInfo(SignatureState State, string Signer, string Organization = "")
{
    public static readonly SignatureInfo Unknown = new(SignatureState.Unknown, "");
    public bool IsValid => State == SignatureState.Valid;
    public bool IsMicrosoft => IsValid && Organization == "Microsoft Corporation";
}

/// <summary>Embedded and catalog signatures through WinVerifyTrust. Never goes online.</summary>
public static unsafe partial class Authenticode
{
    private const uint TrustNoSignature = 0x800B0100, TrustSubjectFormUnknown = 0x800B0003, TrustProviderUnknown = 0x800B0001;
    private const uint TrustBadDigest = 0x80096010;
    private static readonly Guid GenericVerify = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    public static SignatureInfo Check(string path)
    {
        try
        {
            using var file = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var code = VerifyFile(path, file);
            if (code is TrustNoSignature or TrustSubjectFormUnknown or TrustProviderUnknown)
                return CheckCatalog(path, file);
            return Signed(code switch { 0 => SignatureState.Valid, TrustBadDigest => SignatureState.Invalid, _ => SignatureState.Untrusted }, path);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return SignatureInfo.Unknown; }
    }

    /// <summary>Add the signer. Microsoft signs under several names (".NET", "Microsoft Windows"), so keep the organisation too.</summary>
    private static SignatureInfo Signed(SignatureState state, string path)
    {
        try
        {
#pragma warning disable SYSLIB0057 // the replacement loader cannot read the signer of a signed file
            using var certificate = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
#pragma warning restore SYSLIB0057
            var organization = certificate.SubjectName.EnumerateRelativeDistinguishedNames()
                .FirstOrDefault(n => !n.HasMultipleElements && n.GetSingleElementType().Value == "2.5.4.10")?.GetSingleElementValue();
            return new(state, certificate.GetNameInfo(X509NameType.SimpleName, forIssuer: false), organization ?? "");
        }
        catch (CryptographicException) { return new(state, ""); }
    }

    private static uint VerifyFile(string path, SafeFileHandle file)
    {
        fixed (char* name = path)
        {
            var info = new WINTRUST_FILE_INFO { cbStruct = (uint)sizeof(WINTRUST_FILE_INFO), pcwszFilePath = name, hFile = file.DangerousGetHandle() };
            return Verify(1, &info);
        }
    }

    private static uint Verify(uint choice, void* subject)
    {
        var data = new WINTRUST_DATA
        {
            cbStruct = (uint)sizeof(WINTRUST_DATA),
            dwUIChoice = 2,              // no UI
            fdwRevocationChecks = 0,     // no revocation lookups
            dwUnionChoice = choice,
            pSubject = subject,
            dwStateAction = 1,
            dwProvFlags = 0x1000 | 0x10, // cached URLs only, no revocation check
        };
        var action = GenericVerify;
        var result = WinVerifyTrust(-1, &action, &data);
        data.dwStateAction = 2;
        _ = WinVerifyTrust(-1, &action, &data);
        return result;
    }

    /// <summary>Most Windows files carry no embedded signature. Their hashes are listed in signed catalogs.</summary>
    private static SignatureInfo CheckCatalog(string path, SafeFileHandle file)
    {
        foreach (var algorithm in (ReadOnlySpan<string>)["SHA256", "SHA1"])
        {
            if (!CryptCATAdminAcquireContext2(out var admin, 0, algorithm, 0, 0)) continue;
            try
            {
                uint size = 0;
                CryptCATAdminCalcHashFromFileHandle2(admin, file, ref size, null, 0);
                if (size is 0 or > 128) continue;
                var hash = new byte[size];
                fixed (byte* p = hash)
                {
                    if (!CryptCATAdminCalcHashFromFileHandle2(admin, file, ref size, p, 0)) continue;
                    var catalog = CryptCATAdminEnumCatalogFromHash(admin, p, size, 0, 0);
                    if (catalog == 0) continue;
                    try
                    {
                        var info = new CATALOG_INFO { cbStruct = (uint)sizeof(CATALOG_INFO) };
                        if (!CryptCATCatalogInfoFromContext(catalog, &info, 0)) continue;
                        var catalogPath = new string(info.wszCatalogFile);
                        var tag = Convert.ToHexString(hash);
                        fixed (char* catalogName = catalogPath, member = path, memberTag = tag)
                        {
                            var subject = new WINTRUST_CATALOG_INFO
                            {
                                cbStruct = (uint)sizeof(WINTRUST_CATALOG_INFO),
                                pcwszCatalogFilePath = catalogName,
                                pcwszMemberTag = memberTag,
                                pcwszMemberFilePath = member,
                                hMemberFile = file.DangerousGetHandle(),
                                pbCalculatedFileHash = p,
                                cbCalculatedFileHash = size,
                                hCatAdmin = admin,
                            };
                            var code = Verify(2, &subject);
                            return Signed(code == 0 ? SignatureState.Valid : SignatureState.Untrusted, catalogPath);
                        }
                    }
                    finally { CryptCATAdminReleaseCatalogContext(admin, catalog, 0); }
                }
            }
            finally { CryptCATAdminReleaseContext(admin, 0); }
        }
        return new(SignatureState.Unsigned, "");
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_FILE_INFO { public uint cbStruct; public char* pcwszFilePath; public nint hFile; public nint pgKnownSubject; }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_CATALOG_INFO
    {
        public uint cbStruct, dwCatalogVersion;
        public char* pcwszCatalogFilePath, pcwszMemberTag, pcwszMemberFilePath;
        public nint hMemberFile;
        public byte* pbCalculatedFileHash;
        public uint cbCalculatedFileHash;
        public nint pcCatalogContext, hCatAdmin;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;
        public nint pPolicyCallbackData, pSIPClientData;
        public uint dwUIChoice, fdwRevocationChecks, dwUnionChoice;
        public void* pSubject;
        public uint dwStateAction;
        public nint hWVTStateData, pwszURLReference;
        public uint dwProvFlags, dwUIContext;
        public nint pSignatureSettings;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct CATALOG_INFO { public uint cbStruct; public fixed char wszCatalogFile[260]; }

    [LibraryImport("wintrust.dll")]
    private static partial uint WinVerifyTrust(nint window, Guid* action, WINTRUST_DATA* data);

    [LibraryImport("wintrust.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptCATAdminAcquireContext2(out nint admin, nint subsystem, string algorithm, nint policy, uint flags);

    [LibraryImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptCATAdminCalcHashFromFileHandle2(nint admin, SafeFileHandle file, ref uint size, byte* hash, uint flags);

    [LibraryImport("wintrust.dll", SetLastError = true)]
    private static partial nint CryptCATAdminEnumCatalogFromHash(nint admin, byte* hash, uint size, uint flags, nint previous);

    [LibraryImport("wintrust.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptCATCatalogInfoFromContext(nint catalog, CATALOG_INFO* info, uint flags);

    [LibraryImport("wintrust.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptCATAdminReleaseCatalogContext(nint admin, nint catalog, uint flags);

    [LibraryImport("wintrust.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CryptCATAdminReleaseContext(nint admin, uint flags);
}
