using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;

namespace MicronIISSSLManager.Services;

public sealed record PrivateKeyAclStatus(
    bool HasKey,
    string KeyType,
    string UniqueContainerName,
    string KeyFilePath,
    bool IisReadable,
    IReadOnlyList<string> IdentitiesWithRead,
    string Summary,
    string Error);

internal interface IKeyFileAclAccessor
{
    bool FileExists(string path);
    IReadOnlyList<string> GetReadAccessIdentities(string path);
    (bool Ok, string Error) GrantReadAccess(string path, string identityName);
}

/// <summary>
/// Pure C# inspector and repair tool for Windows CryptoAPI / CNG private key file NTFS ACLs
/// (<c>%ProgramData%\Microsoft\Crypto\RSA\MachineKeys</c> and <c>...\Crypto\Keys</c>). Stops
/// silent <c>Schannel 36870 / Access Denied</c> HTTPS outages when a certificate has a private
/// key but IIS / AppPool accounts cannot read it.
/// </summary>
public sealed class PrivateKeyAclService
{
    private static readonly SecurityIdentifier IisUsersSid = new("S-1-5-32-568"); // BUILTIN\IIS_IUSRS
    private static readonly SecurityIdentifier NetworkServiceSid = new(WellKnownSidType.NetworkServiceSid, null);
    private static readonly SecurityIdentifier LocalSystemSid = new(WellKnownSidType.LocalSystemSid, null);

    private readonly IKeyFileAclAccessor _aclAccessor;
    private readonly Action<string, string, string, string, bool> _recordJournal;

    public PrivateKeyAclService()
        : this(new WindowsKeyFileAclAccessor(), DefaultRecordJournal)
    {
    }

    internal PrivateKeyAclService(
        IKeyFileAclAccessor aclAccessor,
        Action<string, string, string, string, bool>? recordJournal = null)
    {
        _aclAccessor = aclAccessor;
        _recordJournal = recordJournal ?? DefaultRecordJournal;
    }

    private static void DefaultRecordJournal(string action, string target, string detail, string verification, bool ok) =>
        _ = ChangeJournalService.Record(action, target, detail, verification, ok);

    public PrivateKeyAclStatus Inspect(X509Certificate2 cert, string? appPoolName = null)
    {
        if (!cert.HasPrivateKey)
        {
            return new PrivateKeyAclStatus(
                false, "None", "", "", false, Array.Empty<string>(),
                "No private key is attached to this certificate.", "");
        }

        var (keyType, uniqueName, candidateDirs) = LocateKeyContainer(cert);
        if (string.IsNullOrWhiteSpace(uniqueName))
        {
            return new PrivateKeyAclStatus(
                true, keyType, "", "", true, Array.Empty<string>(),
                $"Private key present ({keyType}); file-level ACL container name not exposed (assumed hardware/Ephemeral/CSP).",
                "");
        }

        var keyPath = candidateDirs
            .Select(dir => Path.Combine(dir, uniqueName))
            .FirstOrDefault(p => _aclAccessor.FileExists(p)) ?? "";

        if (keyPath.Length == 0)
        {
            return new PrivateKeyAclStatus(
                true, keyType, uniqueName, "", true, Array.Empty<string>(),
                $"Private key container '{uniqueName}' ({keyType}) is not in MachineKeys (likely user-profile or HSM key).",
                "");
        }

        try
        {
            var identities = _aclAccessor.GetReadAccessIdentities(keyPath);
            var readable = HasIisReadIdentity(identities, appPoolName);
            var summary = readable
                ? $"IIS-readable ({string.Join(", ", identities.Take(4))})"
                : $"Missing IIS read permission on key file '{Path.GetFileName(keyPath)}' (current: {(identities.Count == 0 ? "Administrators/Owner only" : string.Join(", ", identities))})";

            return new PrivateKeyAclStatus(true, keyType, uniqueName, keyPath, readable, identities, summary, "");
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or PrivilegeNotHeldException)
        {
            return new PrivateKeyAclStatus(
                true, keyType, uniqueName, keyPath, false, Array.Empty<string>(),
                $"Could not read key file ACL ({ex.Message}). Run as Administrator to inspect/repair.",
                ex.Message);
        }
    }

    public (bool Ok, string Message) GrantIisReadAccess(X509Certificate2 cert, string? appPoolName = null)
    {
        var status = Inspect(cert, appPoolName);
        if (!status.HasKey)
            return (false, "Certificate has no private key.");
        if (string.IsNullOrWhiteSpace(status.KeyFilePath))
            return (false, "Could not locate a machine-level CAPI/CNG private key file on disk for this certificate.");

        var targets = new List<string> { ResolveAccountName(IisUsersSid, @"BUILTIN\IIS_IUSRS") };
        if (!string.IsNullOrWhiteSpace(appPoolName))
        {
            var trimmed = appPoolName.Trim();
            var formatted = trimmed.Contains('\\', StringComparison.Ordinal) ||
                            trimmed.Equals("NETWORK SERVICE", StringComparison.OrdinalIgnoreCase) ||
                            trimmed.Equals("LOCAL SERVICE", StringComparison.OrdinalIgnoreCase) ||
                            trimmed.Equals("SYSTEM", StringComparison.OrdinalIgnoreCase)
                ? trimmed
                : $"IIS AppPool\\{trimmed}";
            if (!targets.Contains(formatted, StringComparer.OrdinalIgnoreCase))
                targets.Add(formatted);
        }

        var applied = new List<string>();
        foreach (var target in targets)
        {
            var (ok, err) = _aclAccessor.GrantReadAccess(status.KeyFilePath, target);
            if (!ok)
            {
                if (target.StartsWith("IIS AppPool\\", StringComparison.OrdinalIgnoreCase) && applied.Count > 0)
                    continue; // BUILTIN\IIS_IUSRS succeeded; custom AppPool SID may not exist outside full IIS.

                _recordJournal("Private key ACL repair", cert.Thumbprint, err, "Failed.", false);
                return (false, err);
            }
            applied.Add(target);
        }

        var verify = Inspect(cert, appPoolName);
        var msg = verify.IisReadable
            ? $"Granted Read access on {Path.GetFileName(status.KeyFilePath)} to {string.Join(" & ", applied)} and verified ACL."
            : $"Applied Read rule for {string.Join(" & ", applied)}, but verification reported: {verify.Summary}";

        _recordJournal("Private key ACL repair", cert.Thumbprint, status.KeyFilePath, msg, verify.IisReadable);
        return (verify.IisReadable, msg);
    }

    public static (bool Ok, string Message) GrantIisReadAccessByThumbprint(string thumbprint, string storeName = "My", string? appPoolAccount = null)
    {
        using var cert = IisService.FindCertificate(thumbprint, storeName);
        if (cert is null)
            return (false, $"Certificate '{thumbprint}' was not found in LocalMachine\\{storeName}.");
        return new PrivateKeyAclService().GrantIisReadAccess(cert, appPoolAccount);
    }

    internal static bool HasIisReadIdentity(IReadOnlyList<string> identitiesWithRead, string? appPoolName = null)
    {
        var specificAccount = !string.IsNullOrWhiteSpace(appPoolName)
            ? (appPoolName.Contains('\\', StringComparison.Ordinal) ? appPoolName.Trim() : $"IIS AppPool\\{appPoolName.Trim()}")
            : "";

        foreach (var raw in identitiesWithRead)
        {
            var id = raw.Trim();
            if (id.Length == 0) continue;

            if (!string.IsNullOrEmpty(specificAccount) &&
                id.Equals(specificAccount, StringComparison.OrdinalIgnoreCase))
                return true;

            if (id.Contains("IIS_IUSRS", StringComparison.OrdinalIgnoreCase) ||
                id.Contains("NETWORK SERVICE", StringComparison.OrdinalIgnoreCase) ||
                id.Contains("Authenticated Users", StringComparison.OrdinalIgnoreCase) ||
                id.Equals("Everyone", StringComparison.OrdinalIgnoreCase) ||
                id.Equals(IisUsersSid.Value, StringComparison.OrdinalIgnoreCase) ||
                id.Equals(NetworkServiceSid.Value, StringComparison.OrdinalIgnoreCase) ||
                id.StartsWith(@"IIS APPPOOL\", StringComparison.OrdinalIgnoreCase))
            {
                if (string.IsNullOrWhiteSpace(appPoolName) ||
                    !id.StartsWith(@"IIS APPPOOL\", StringComparison.OrdinalIgnoreCase) ||
                    id.Equals(specificAccount, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }
        return false;
    }

    private static (string KeyType, string UniqueName, IReadOnlyList<string> CandidateDirs) LocateKeyContainer(X509Certificate2 cert)
    {
        var programData = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        var capiDir = Path.Combine(programData, "Microsoft", "Crypto", "RSA", "MachineKeys");
        var cngDir = Path.Combine(programData, "Microsoft", "Crypto", "Keys");

        try
        {
            using var rsa = cert.GetRSAPrivateKey();
            if (rsa is RSACng rsaCng)
            {
                var unique = rsaCng.Key.UniqueName ?? "";
                return ("CNG RSA", unique, [cngDir, capiDir]);
            }
            if (rsa is RSACryptoServiceProvider rsaCsp)
            {
                var unique = rsaCsp.CspKeyContainerInfo.UniqueKeyContainerName ?? "";
                return ("CAPI RSA", unique, [capiDir, cngDir]);
            }
        }
        catch
        {
            // Fallback to ECDSA below.
        }

        try
        {
            using var ecdsa = cert.GetECDsaPrivateKey();
            if (ecdsa is ECDsaCng ecCng)
            {
                var unique = ecCng.Key.UniqueName ?? "";
                return ("CNG ECDSA", unique, [cngDir]);
            }
        }
        catch
        {
            // Ignored.
        }

        return (cert.PublicKey.Oid.FriendlyName ?? "Unknown", "", Array.Empty<string>());
    }

    private static string ResolveAccountName(SecurityIdentifier sid, string fallback)
    {
        try
        {
            return sid.Translate(typeof(NTAccount)).Value;
        }
        catch
        {
            return fallback;
        }
    }

    private sealed class WindowsKeyFileAclAccessor : IKeyFileAclAccessor
    {
        public bool FileExists(string path) => File.Exists(path);

        public IReadOnlyList<string> GetReadAccessIdentities(string path)
        {
            var info = new FileInfo(path);
            var security = info.GetAccessControl(AccessControlSections.Access);
            var rules = security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(NTAccount));
            var list = new List<string>();
            foreach (FileSystemAccessRule rule in rules)
            {
                if (rule.AccessControlType != AccessControlType.Allow)
                    continue;
                if ((rule.FileSystemRights & FileSystemRights.ReadData) == 0 &&
                    (rule.FileSystemRights & FileSystemRights.Read) == 0 &&
                    (rule.FileSystemRights & FileSystemRights.FullControl) == 0)
                    continue;

                var val = rule.IdentityReference.Value;
                if (!val.Equals(ResolveAccountName(LocalSystemSid, @"NT AUTHORITY\SYSTEM"), StringComparison.OrdinalIgnoreCase) &&
                    !val.Equals(@"BUILTIN\Administrators", StringComparison.OrdinalIgnoreCase) &&
                    !list.Contains(val, StringComparer.OrdinalIgnoreCase))
                {
                    list.Add(val);
                }
            }
            return list;
        }

        public (bool Ok, string Error) GrantReadAccess(string path, string identityName)
        {
            try
            {
                var info = new FileInfo(path);
                var security = info.GetAccessControl(AccessControlSections.Access);
                var rule = new FileSystemAccessRule(
                    identityName,
                    FileSystemRights.Read,
                    AccessControlType.Allow);
                security.AddAccessRule(rule);
                info.SetAccessControl(security);
                return (true, "");
            }
            catch (Exception ex)
            {
                return (false, $"Could not update private key ACL for '{identityName}': {ex.Message}");
            }
        }
    }
}
