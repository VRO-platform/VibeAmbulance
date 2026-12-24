using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using Microsoft.Win32.SafeHandles;

namespace VibeAmbulance.Core;

public enum SignatureStatus
{
    /// <summary>The file hash matches the signature and the chain ends in a trusted root.</summary>
    Trusted,
    /// <summary>There is a signature, but Windows does not trust its certificate (self-signed, expired, revoked).</summary>
    Untrusted,
    /// <summary>The file was changed after it was signed.</summary>
    Tampered,
    Unsigned,
    /// <summary>The file could not be read, so nothing is known about its signature.</summary>
    Unknown,
}

public sealed record SignatureInfo(SignatureStatus Status, string? SignerName, string? Organization, string? Issuer, bool IsCatalogSigned)
{
    public bool IsTrusted => Status == SignatureStatus.Trusted;

    /// <summary>Only a certificate that Windows trusts counts: anybody can self-sign as "Microsoft Corporation".</summary>
    public bool IsMicrosoft => IsTrusted && string.Equals(Organization, "Microsoft Corporation", StringComparison.OrdinalIgnoreCase);

    public string StatusText => Status switch
    {
        SignatureStatus.Trusted => T($"Подпись действительна: {SignerName}"),
        SignatureStatus.Untrusted => T($"Подпись есть, но Windows ей не доверяет: {SignerName}"),
        SignatureStatus.Tampered => T("Файл изменён после подписания"),
        SignatureStatus.Unsigned => T("Файл не подписан"),
        _ => T("Не удалось проверить подпись"),
    };
}

/// <summary>Checks Authenticode signatures, embedded or in a system catalog, with WinVerifyTrust.</summary>
public static class AuthenticodeVerifier
{
    private static readonly ConcurrentDictionary<(string Path, long Length, long WriteTicks), SignatureInfo> Cache = new();

    public static SignatureInfo Verify(string filePath)
    {
        try
        {
            var file = new FileInfo(filePath);
            if (!file.Exists) return Unknown;
            var key = (file.FullName.ToUpperInvariant(), file.Length, file.LastWriteTimeUtc.Ticks);
            if (Cache.TryGetValue(key, out var cached)) return cached;

            var info = VerifyEmbedded(file.FullName);
            if (info.Status == SignatureStatus.Unsigned)
                info = VerifyCatalog(file.FullName) ?? info;
            if (info.Status != SignatureStatus.Unknown)
                Cache[key] = info;
            return info;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or System.Security.Cryptography.CryptographicException)
        {
            return Unknown;
        }
    }

    private static SignatureInfo Unknown { get; } = new(SignatureStatus.Unknown, null, null, null, false);

    private static SignatureInfo VerifyEmbedded(string path)
    {
        var fileInfo = new WINTRUST_FILE_INFO { cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(), pcwszFilePath = path };
        IntPtr pInfo = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
        try
        {
            Marshal.StructureToPtr(fileInfo, pInfo, false);
            return RunVerify(WTD_CHOICE_FILE, pInfo, isCatalog: false);
        }
        finally
        {
            Marshal.DestroyStructure<WINTRUST_FILE_INFO>(pInfo);
            Marshal.FreeHGlobal(pInfo);
        }
    }

    /// <summary>Most files of Windows itself carry no signature inside: their hash is listed in a signed catalog.</summary>
    private static SignatureInfo? VerifyCatalog(string path)
    {
        using SafeFileHandle handle = File.OpenHandle(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        foreach (string algorithm in new[] { "SHA256", "SHA1" })
        {
            if (!CryptCATAdminAcquireContext2(out IntPtr admin, IntPtr.Zero, algorithm, IntPtr.Zero, 0)) continue;
            try
            {
                uint size = 0;
                CryptCATAdminCalcHashFromFileHandle2(admin, handle, ref size, null, 0);
                if (size == 0) continue;
                var hash = new byte[size];
                if (!CryptCATAdminCalcHashFromFileHandle2(admin, handle, ref size, hash, 0)) continue;

                IntPtr previous = IntPtr.Zero;
                IntPtr catalog = CryptCATAdminEnumCatalogFromHash(admin, hash, size, 0, ref previous);
                if (catalog == IntPtr.Zero) continue;
                try
                {
                    var catalogInfo = new CATALOG_INFO { cbStruct = (uint)Marshal.SizeOf<CATALOG_INFO>() };
                    if (!CryptCATCatalogInfoFromContext(catalog, ref catalogInfo, 0)) continue;
                    return VerifyWithCatalog(path, catalogInfo.wszCatalogFile, hash, admin);
                }
                finally
                {
                    CryptCATAdminReleaseCatalogContext(admin, catalog, 0);
                }
            }
            finally
            {
                CryptCATAdminReleaseContext(admin, 0);
            }
        }
        return null;
    }

    private static SignatureInfo VerifyWithCatalog(string path, string catalogPath, byte[] hash, IntPtr admin)
    {
        GCHandle hashPin = GCHandle.Alloc(hash, GCHandleType.Pinned);
        IntPtr pInfo = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_CATALOG_INFO>());
        try
        {
            var info = new WINTRUST_CATALOG_INFO
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_CATALOG_INFO>(),
                pcwszCatalogFilePath = catalogPath,
                pcwszMemberTag = Convert.ToHexString(hash),
                pcwszMemberFilePath = path,
                pbCalculatedFileHash = hashPin.AddrOfPinnedObject(),
                cbCalculatedFileHash = (uint)hash.Length,
                hCatAdmin = admin,
            };
            Marshal.StructureToPtr(info, pInfo, false);
            return RunVerify(WTD_CHOICE_CATALOG, pInfo, isCatalog: true);
        }
        finally
        {
            Marshal.DestroyStructure<WINTRUST_CATALOG_INFO>(pInfo);
            Marshal.FreeHGlobal(pInfo);
            hashPin.Free();
        }
    }

    private static SignatureInfo RunVerify(uint choice, IntPtr pInfo, bool isCatalog)
    {
        var data = new WINTRUST_DATA
        {
            cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
            dwUIChoice = WTD_UI_NONE,
            fdwRevocationChecks = WTD_REVOKE_NONE,
            dwUnionChoice = choice,
            pInfo = pInfo,
            dwStateAction = WTD_STATEACTION_VERIFY,
            // No network access: a check of hundreds of processes must not wait for revocation servers.
            dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL,
        };
        Guid action = GenericVerifyV2;
        uint result = WinVerifyTrust(INVALID_HANDLE_VALUE, ref action, ref data);
        try
        {
            var status = result switch
            {
                0 => SignatureStatus.Trusted,
                TRUST_E_NOSIGNATURE or TRUST_E_SUBJECT_FORM_UNKNOWN or TRUST_E_PROVIDER_UNKNOWN => SignatureStatus.Unsigned,
                TRUST_E_BAD_DIGEST => SignatureStatus.Tampered,
                CRYPT_E_FILE_ERROR => SignatureStatus.Unknown,
                _ => SignatureStatus.Untrusted,
            };
            using X509Certificate2? signer = status is SignatureStatus.Unsigned or SignatureStatus.Unknown ? null : GetSigner(data.hWVTStateData);
            return new SignatureInfo(status, signer?.GetNameInfo(X509NameType.SimpleName, false), GetOrganization(signer),
                signer?.GetNameInfo(X509NameType.SimpleName, true), isCatalog);
        }
        finally
        {
            data.dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(INVALID_HANDLE_VALUE, ref action, ref data);
        }
    }

    private static X509Certificate2? GetSigner(IntPtr stateData)
    {
        IntPtr provider = WTHelperProvDataFromStateData(stateData);
        IntPtr signer = provider == IntPtr.Zero ? IntPtr.Zero : WTHelperGetProvSignerFromChain(provider, 0, false, 0);
        IntPtr cert = signer == IntPtr.Zero ? IntPtr.Zero : WTHelperGetProvCertFromChain(signer, 0);
        if (cert == IntPtr.Zero) return null;
        IntPtr context = Marshal.PtrToStructure<CRYPT_PROVIDER_CERT>(cert).pCert;
        return context == IntPtr.Zero ? null : new X509Certificate2(context);
    }

    private static string? GetOrganization(X509Certificate2? cert)
    {
        if (cert is null) return null;
        foreach (var part in cert.SubjectName.EnumerateRelativeDistinguishedNames())
        {
            if (!part.HasMultipleElements && part.GetSingleElementType().Value == "2.5.4.10")
                return part.GetSingleElementValue();
        }
        return null;
    }

    // ----- Native part (wintrust.dll) -----

    private static readonly Guid GenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
    private static readonly IntPtr INVALID_HANDLE_VALUE = new(-1);
    private const uint WTD_UI_NONE = 2, WTD_REVOKE_NONE = 0, WTD_CHOICE_FILE = 1, WTD_CHOICE_CATALOG = 2;
    private const uint WTD_STATEACTION_VERIFY = 1, WTD_STATEACTION_CLOSE = 2, WTD_CACHE_ONLY_URL_RETRIEVAL = 0x1000;
    private const uint TRUST_E_PROVIDER_UNKNOWN = 0x800B0001, TRUST_E_SUBJECT_FORM_UNKNOWN = 0x800B0003;
    private const uint TRUST_E_NOSIGNATURE = 0x800B0100, TRUST_E_BAD_DIGEST = 0x80096010, CRYPT_E_FILE_ERROR = 0x80092003;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_FILE_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszFilePath;
        public IntPtr hFile;
        public IntPtr pgKnownSubject;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_CATALOG_INFO
    {
        public uint cbStruct;
        public uint dwCatalogVersion;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszCatalogFilePath;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszMemberTag;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszMemberFilePath;
        public IntPtr hMemberFile;
        public IntPtr pbCalculatedFileHash;
        public uint cbCalculatedFileHash;
        public IntPtr pcCatalogContext;
        public IntPtr hCatAdmin;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct;
        public IntPtr pPolicyCallbackData;
        public IntPtr pSIPClientData;
        public uint dwUIChoice;
        public uint fdwRevocationChecks;
        public uint dwUnionChoice;
        public IntPtr pInfo;
        public uint dwStateAction;
        public IntPtr hWVTStateData;
        public IntPtr pwszURLReference;
        public uint dwProvFlags;
        public uint dwUIContext;
        public IntPtr pSignatureSettings;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CATALOG_INFO
    {
        public uint cbStruct;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string wszCatalogFile;
    }

    /// <summary>Only the beginning of the native structure: the rest is not used.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct CRYPT_PROVIDER_CERT
    {
        public uint cbStruct;
        public IntPtr pCert;
    }

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern uint WinVerifyTrust(IntPtr hwnd, ref Guid pgActionID, ref WINTRUST_DATA pWVTData);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern IntPtr WTHelperProvDataFromStateData(IntPtr hStateData);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern IntPtr WTHelperGetProvSignerFromChain(IntPtr pProvData, uint idxSigner, [MarshalAs(UnmanagedType.Bool)] bool fCounterSigner, uint idxCounterSigner);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    private static extern IntPtr WTHelperGetProvCertFromChain(IntPtr pSgnr, uint idxCert);

    [DllImport("wintrust.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminAcquireContext2(out IntPtr phCatAdmin, IntPtr pgSubsystem, string pwszHashAlgorithm, IntPtr pStrongHashPolicy, uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr hCatAdmin, SafeFileHandle hFile, ref uint pcbHash, byte[]? pbHash, uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true, SetLastError = true)]
    private static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr hCatAdmin, byte[] pbHash, uint cbHash, uint dwFlags, ref IntPtr phPrevCatInfo);

    [DllImport("wintrust.dll", ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATCatalogInfoFromContext(IntPtr hCatInfo, ref CATALOG_INFO psCatInfo, uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminReleaseCatalogContext(IntPtr hCatAdmin, IntPtr hCatInfo, uint dwFlags);

    [DllImport("wintrust.dll", ExactSpelling = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptCATAdminReleaseContext(IntPtr hCatAdmin, uint dwFlags);
}
