using System.Net;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace MicronIISSSLManager.Services;

public sealed record SelfSignedCertOptions(
    string CommonName,
    IReadOnlyList<string> SubjectAltNames,
    string FriendlyName,
    string KeyAlgorithm,
    int ValidityDays,
    bool Exportable,
    bool InstallToLocalMachine,
    string? PfxOutputPath = null,
    SecureString? PfxPassword = null);

public sealed record SelfSignedCertResult(
    bool Ok,
    string Error,
    string Thumbprint,
    string Subject,
    DateTimeOffset NotBefore,
    DateTimeOffset NotAfter,
    string OutputPath);

public sealed record CodeSigningCertOptions(
    string CommonName,
    string Organization = "",
    string KeyAlgorithm = "RSA 3072",
    int ValidityDays = 730,
    bool Exportable = false,
    bool InstallToCurrentUser = true,
    bool InstallToLocalMachine = false,
    string? CerOutputPath = null,
    string? PfxOutputPath = null,
    SecureString? PfxPassword = null,
    bool Overwrite = false,
    string FriendlyName = "MicroIIS-Care Internal Code Signing");

public sealed record CodeSigningCertResult(
    bool Ok,
    string Error,
    string Thumbprint,
    string Subject,
    DateTimeOffset NotBefore,
    DateTimeOffset NotAfter,
    string CerOutputPath,
    string PfxOutputPath,
    bool InstalledToCurrentUser,
    bool InstalledToLocalMachine);

/// <summary>
/// Creates SAN-aware IIS Server Authentication and Authenticode Code Signing self-signed
/// certificates purely in C# using .NET <see cref="CertificateRequest"/> (no PowerShell).
/// </summary>
public sealed class SelfSignedCertService
{
    private const string ServerAuthOid = "1.3.6.1.5.5.7.3.1";
    private const string CodeSigningOid = "1.3.6.1.5.5.7.3.3";

    public static readonly IReadOnlyList<string> SupportedAlgorithms =
    [
        "RSA 2048",
        "RSA 3072",
        "RSA 4096",
        "ECDSA P-256",
        "ECDSA P-384"
    ];

    public static readonly IReadOnlyList<string> SupportedCodeSigningAlgorithms =
    [
        "RSA 2048",
        "RSA 3072",
        "RSA 4096"
    ];

    public static IReadOnlyList<string> ParseSubjectAltNames(string raw) =>
        (raw ?? "")
            .Split([',', ';', '\r', '\n', ' '], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(s => s.Trim('[', ']'))
            .Where(s => s.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

    public SelfSignedCertResult Create(SelfSignedCertOptions options)
    {
        var built = BuildPfx(options);
        if (!built.Ok)
            return new SelfSignedCertResult(false, built.Error, "", "", default, default, "");

        var savedPath = "";
        if (!string.IsNullOrWhiteSpace(options.PfxOutputPath))
        {
            var fullPath = Path.GetFullPath(options.PfxOutputPath.Trim());
            if (File.Exists(fullPath))
                return new SelfSignedCertResult(false, $"The destination file already exists: {fullPath}", "", "", default, default, "");

            var parent = Path.GetDirectoryName(fullPath);
            if (!string.IsNullOrWhiteSpace(parent))
                Directory.CreateDirectory(parent);

            File.WriteAllBytes(fullPath, built.PfxBytes);
            savedPath = fullPath;
        }

        if (options.InstallToLocalMachine)
            InstallPfxToStore(built.PfxBytes, options.PfxPassword, StoreLocation.LocalMachine, options.Exportable, options.FriendlyName);

        return new SelfSignedCertResult(
            true,
            "",
            built.Thumbprint,
            built.Subject,
            built.NotBefore,
            built.NotAfter,
            savedPath);
    }

    /// <summary>
    /// Creates an internal/lab Authenticode Code Signing self-signed certificate (EKU 1.3.6.1.5.5.7.3.3)
    /// and optionally writes a public-only <c>.cer</c> for GPO deployment, saves a <c>.pfx</c>,
    /// and/or installs it into <c>CurrentUser\My</c> or <c>LocalMachine\My</c>.
    /// </summary>
    public CodeSigningCertResult CreateCodeSigning(CodeSigningCertOptions options)
    {
        var built = BuildCodeSigning(options);
        if (!built.Ok)
            return new CodeSigningCertResult(false, built.Error, "", "", default, default, "", "", false, false);

        var cerPath = "";
        if (!string.IsNullOrWhiteSpace(options.CerOutputPath))
        {
            var err = WriteFileSafely(options.CerOutputPath, built.CerBytes, options.Overwrite, out cerPath);
            if (err.Length > 0)
                return new CodeSigningCertResult(false, err, "", "", default, default, "", "", false, false);
        }

        var pfxPath = "";
        if (!string.IsNullOrWhiteSpace(options.PfxOutputPath))
        {
            var err = WriteFileSafely(options.PfxOutputPath, built.PfxBytes, options.Overwrite, out pfxPath);
            if (err.Length > 0)
                return new CodeSigningCertResult(false, err, "", "", default, default, cerPath, "", false, false);
        }

        if (options.InstallToCurrentUser)
            InstallPfxToStore(built.PfxBytes, options.PfxPassword, StoreLocation.CurrentUser, options.Exportable, options.FriendlyName);

        if (options.InstallToLocalMachine)
            InstallPfxToStore(built.PfxBytes, options.PfxPassword, StoreLocation.LocalMachine, options.Exportable, options.FriendlyName);

        return new CodeSigningCertResult(
            true,
            "",
            built.Thumbprint,
            built.Subject,
            built.NotBefore,
            built.NotAfter,
            cerPath,
            pfxPath,
            options.InstallToCurrentUser,
            options.InstallToLocalMachine);
    }

    internal (bool Ok, string Error, byte[] PfxBytes, string Thumbprint, string Subject, DateTimeOffset NotBefore, DateTimeOffset NotAfter) BuildPfx(
        SelfSignedCertOptions options)
    {
        var sans = options.SubjectAltNames
            .Select(s => s.Trim().Trim('[', ']'))
            .Where(s => s.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var cn = (options.CommonName ?? "").Trim();
        if (cn.Length == 0 && sans.Count > 0)
            cn = sans[0];

        if (cn.Length == 0)
            return FailBuild("Enter a host name (CN) or at least one Subject Alternative Name.");

        if (sans.Count == 0)
            sans.Add(cn);
        else if (!sans.Contains(cn, StringComparer.OrdinalIgnoreCase))
            sans.Insert(0, cn);

        if (options.ValidityDays is < 1 or > 3650)
            return FailBuild("Validity must be between 1 and 3650 days.");

        if (!options.InstallToLocalMachine && string.IsNullOrWhiteSpace(options.PfxOutputPath))
            return FailBuild("Select at least one destination: install to LocalMachine\\My or save a .pfx file.");

        var notBefore = DateTimeOffset.UtcNow.AddMinutes(-5);
        var notAfter = DateTimeOffset.UtcNow.AddDays(options.ValidityDays);
        var distinguishedName = new X500DistinguishedName($"CN={cn}");
        var sanBuilder = new SubjectAlternativeNameBuilder();
        foreach (var entry in sans)
        {
            if (IPAddress.TryParse(entry, out var ip))
                sanBuilder.AddIpAddress(ip);
            else
                sanBuilder.AddDnsName(entry);
        }

        using var cert = CreateSignedCertificate(distinguishedName, options.KeyAlgorithm, ServerAuthOid, sanBuilder, notBefore, notAfter);
        if (!string.IsNullOrWhiteSpace(options.FriendlyName) && OperatingSystem.IsWindows())
            cert.FriendlyName = options.FriendlyName.Trim();

        var pfxBytes = cert.Export(X509ContentType.Pfx, Reveal(options.PfxPassword));
        return (true, "", pfxBytes, cert.Thumbprint ?? "", cert.Subject, notBefore, notAfter);
    }

    internal (bool Ok, string Error, byte[] CerBytes, byte[] PfxBytes, string Thumbprint, string Subject, DateTimeOffset NotBefore, DateTimeOffset NotAfter) BuildCodeSigning(
        CodeSigningCertOptions options)
    {
        var cn = (options.CommonName ?? "").Trim();
        if (cn.Length == 0)
            return FailCodeSign("Enter a Common Name (CN) for the Code Signing certificate.");

        if (options.ValidityDays is < 1 or > 3650)
            return FailCodeSign("Validity must be between 1 and 3650 days.");

        var hasKeyTarget = options.InstallToCurrentUser
            || options.InstallToLocalMachine
            || !string.IsNullOrWhiteSpace(options.PfxOutputPath);
        if (!hasKeyTarget)
            return FailCodeSign("Select at least one key destination: install to CurrentUser\\My, LocalMachine\\My, or save a .pfx file.");

        var algo = string.IsNullOrWhiteSpace(options.KeyAlgorithm) ? "RSA 3072" : options.KeyAlgorithm.Trim();
        if (!SupportedCodeSigningAlgorithms.Contains(algo, StringComparer.OrdinalIgnoreCase))
            return FailCodeSign($"Code Signing supports {string.Join(", ", SupportedCodeSigningAlgorithms)}.");

        if (!options.Overwrite)
        {
            if (!string.IsNullOrWhiteSpace(options.CerOutputPath) && File.Exists(Path.GetFullPath(options.CerOutputPath.Trim())))
                return FailCodeSign($"The destination file already exists: {Path.GetFullPath(options.CerOutputPath.Trim())}");
            if (!string.IsNullOrWhiteSpace(options.PfxOutputPath) && File.Exists(Path.GetFullPath(options.PfxOutputPath.Trim())))
                return FailCodeSign($"The destination file already exists: {Path.GetFullPath(options.PfxOutputPath.Trim())}");
        }

        var notBefore = DateTimeOffset.UtcNow.AddMinutes(-5);
        var notAfter = DateTimeOffset.UtcNow.AddDays(options.ValidityDays);
        var org = (options.Organization ?? "").Trim();
        var dnBuilder = new X500DistinguishedNameBuilder();
        dnBuilder.AddCommonName(cn);
        if (org.Length > 0)
            dnBuilder.AddOrganizationName(org);
        var distinguishedName = dnBuilder.Build();

        using var cert = CreateSignedCertificate(distinguishedName, algo, CodeSigningOid, null, notBefore, notAfter);
        if (!string.IsNullOrWhiteSpace(options.FriendlyName) && OperatingSystem.IsWindows())
            cert.FriendlyName = options.FriendlyName.Trim();

        var cerBytes = cert.Export(X509ContentType.Cert);
        var pfxBytes = cert.Export(X509ContentType.Pfx, Reveal(options.PfxPassword));
        return (true, "", cerBytes, pfxBytes, cert.Thumbprint ?? "", cert.Subject, notBefore, notAfter);
    }

    private static X509Certificate2 CreateSignedCertificate(
        X500DistinguishedName subject,
        string algorithm,
        string ekuOid,
        SubjectAlternativeNameBuilder? sanBuilder,
        DateTimeOffset notBefore,
        DateTimeOffset notAfter)
    {
        return algorithm.ToUpperInvariant() switch
        {
            "RSA 3072" => BuildRsa(subject, 3072, ekuOid, sanBuilder, notBefore, notAfter),
            "RSA 4096" => BuildRsa(subject, 4096, ekuOid, sanBuilder, notBefore, notAfter),
            "ECDSA P-256" => BuildEcdsa(subject, ECCurve.NamedCurves.nistP256, ekuOid, sanBuilder, notBefore, notAfter),
            "ECDSA P-384" => BuildEcdsa(subject, ECCurve.NamedCurves.nistP384, ekuOid, sanBuilder, notBefore, notAfter),
            _ => BuildRsa(subject, 2048, ekuOid, sanBuilder, notBefore, notAfter)
        };
    }

    private static X509Certificate2 BuildRsa(
        X500DistinguishedName subject,
        int keySize,
        string ekuOid,
        SubjectAlternativeNameBuilder? sanBuilder,
        DateTimeOffset notBefore,
        DateTimeOffset notAfter)
    {
        using var rsa = RSA.Create(keySize);
        var req = new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var keyUsage = ekuOid == CodeSigningOid
            ? X509KeyUsageFlags.DigitalSignature
            : X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment;
        AddExtensions(req, ekuOid, sanBuilder, keyUsage);
        return req.CreateSelfSigned(notBefore, notAfter);
    }

    private static X509Certificate2 BuildEcdsa(
        X500DistinguishedName subject,
        ECCurve curve,
        string ekuOid,
        SubjectAlternativeNameBuilder? sanBuilder,
        DateTimeOffset notBefore,
        DateTimeOffset notAfter)
    {
        using var ecdsa = ECDsa.Create(curve);
        var req = new CertificateRequest(subject, ecdsa, HashAlgorithmName.SHA256);
        AddExtensions(req, ekuOid, sanBuilder, X509KeyUsageFlags.DigitalSignature);
        return req.CreateSelfSigned(notBefore, notAfter);
    }

    private static void AddExtensions(
        CertificateRequest request,
        string ekuOid,
        SubjectAlternativeNameBuilder? sanBuilder,
        X509KeyUsageFlags keyUsage)
    {
        request.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(certificateAuthority: false, hasPathLengthConstraint: false, pathLengthConstraint: 0, critical: true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(keyUsage, critical: true));
        request.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension([new Oid(ekuOid)], critical: false));
        if (sanBuilder is not null)
            request.CertificateExtensions.Add(sanBuilder.Build());
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, critical: false));
    }

    private static void InstallPfxToStore(
        byte[] pfxBytes,
        SecureString? password,
        StoreLocation location,
        bool exportable,
        string? friendlyName)
    {
        var flags = location == StoreLocation.LocalMachine
            ? X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.PersistKeySet
            : X509KeyStorageFlags.UserKeySet | X509KeyStorageFlags.PersistKeySet;
        if (exportable)
            flags |= X509KeyStorageFlags.Exportable;

        using var persisted = X509CertificateLoader.LoadPkcs12(pfxBytes, Reveal(password), flags);
        if (!string.IsNullOrWhiteSpace(friendlyName) && OperatingSystem.IsWindows())
            persisted.FriendlyName = friendlyName.Trim();

        using var store = new X509Store(StoreName.My, location);
        store.Open(OpenFlags.ReadWrite);
        store.Add(persisted);
    }

    private static string WriteFileSafely(string rawPath, byte[] data, bool overwrite, out string savedPath)
    {
        savedPath = "";
        var fullPath = Path.GetFullPath(rawPath.Trim());
        if (!overwrite && File.Exists(fullPath))
            return $"The destination file already exists: {fullPath}";

        var parent = Path.GetDirectoryName(fullPath);
        if (!string.IsNullOrWhiteSpace(parent))
            Directory.CreateDirectory(parent);

        File.WriteAllBytes(fullPath, data);
        savedPath = fullPath;
        return "";
    }

    private static (bool, string, byte[], byte[], string, string, DateTimeOffset, DateTimeOffset) FailCodeSign(string error) =>
        (false, error, Array.Empty<byte>(), Array.Empty<byte>(), "", "", default, default);

    private static (bool, string, byte[], string, string, DateTimeOffset, DateTimeOffset) FailBuild(string error) =>
        (false, error, Array.Empty<byte>(), "", "", default, default);

    private static string? Reveal(SecureString? secret)
    {
        if (secret is null) return null;
        var ptr = Marshal.SecureStringToGlobalAllocUnicode(secret);
        try
        {
            return Marshal.PtrToStringUni(ptr);
        }
        finally
        {
            Marshal.ZeroFreeGlobalAllocUnicode(ptr);
        }
    }
}
