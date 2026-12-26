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

/// <summary>
/// Creates SAN-aware IIS Server Authentication self-signed certificates purely in C# using .NET
/// <see cref="CertificateRequest"/> (replacing PowerShell <c>New-SelfSignedCertificate</c>),
/// supporting RSA 2048/3072/4096 and ECDSA P-256/P-384.
/// </summary>
public sealed class SelfSignedCertService
{
    public static readonly IReadOnlyList<string> SupportedAlgorithms =
    [
        "RSA 2048",
        "RSA 3072",
        "RSA 4096",
        "ECDSA P-256",
        "ECDSA P-384"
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
        {
            var flags = X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.PersistKeySet;
            if (options.Exportable)
                flags |= X509KeyStorageFlags.Exportable;

            using var persisted = X509CertificateLoader.LoadPkcs12(built.PfxBytes, Reveal(options.PfxPassword), flags);
            if (!string.IsNullOrWhiteSpace(options.FriendlyName) && OperatingSystem.IsWindows())
                persisted.FriendlyName = options.FriendlyName.Trim();

            using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadWrite);
            store.Add(persisted);
        }

        return new SelfSignedCertResult(
            true,
            "",
            built.Thumbprint,
            built.Subject,
            built.NotBefore,
            built.NotAfter,
            savedPath);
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

        using var cert = CreateSignedCertificate(distinguishedName, options.KeyAlgorithm, sanBuilder, notBefore, notAfter);
        if (!string.IsNullOrWhiteSpace(options.FriendlyName) && OperatingSystem.IsWindows())
            cert.FriendlyName = options.FriendlyName.Trim();

        var pfxBytes = cert.Export(X509ContentType.Pfx, Reveal(options.PfxPassword));
        return (true, "", pfxBytes, cert.Thumbprint ?? "", cert.Subject, notBefore, notAfter);
    }

    private static X509Certificate2 CreateSignedCertificate(
        X500DistinguishedName subject,
        string algorithm,
        SubjectAlternativeNameBuilder sanBuilder,
        DateTimeOffset notBefore,
        DateTimeOffset notAfter)
    {
        switch (algorithm)
        {
            case "RSA 3072":
                return BuildRsa(subject, 3072, sanBuilder, notBefore, notAfter);
            case "RSA 4096":
                return BuildRsa(subject, 4096, sanBuilder, notBefore, notAfter);
            case "ECDSA P-256":
                return BuildEcdsa(subject, ECCurve.NamedCurves.nistP256, sanBuilder, notBefore, notAfter);
            case "ECDSA P-384":
                return BuildEcdsa(subject, ECCurve.NamedCurves.nistP384, sanBuilder, notBefore, notAfter);
            default:
                return BuildRsa(subject, 2048, sanBuilder, notBefore, notAfter);
        }
    }

    private static X509Certificate2 BuildRsa(
        X500DistinguishedName subject,
        int keySize,
        SubjectAlternativeNameBuilder sanBuilder,
        DateTimeOffset notBefore,
        DateTimeOffset notAfter)
    {
        using var rsa = RSA.Create(keySize);
        var req = new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        AddServerExtensions(req, sanBuilder, X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment);
        return req.CreateSelfSigned(notBefore, notAfter);
    }

    private static X509Certificate2 BuildEcdsa(
        X500DistinguishedName subject,
        ECCurve curve,
        SubjectAlternativeNameBuilder sanBuilder,
        DateTimeOffset notBefore,
        DateTimeOffset notAfter)
    {
        using var ecdsa = ECDsa.Create(curve);
        var req = new CertificateRequest(subject, ecdsa, HashAlgorithmName.SHA256);
        AddServerExtensions(req, sanBuilder, X509KeyUsageFlags.DigitalSignature);
        return req.CreateSelfSigned(notBefore, notAfter);
    }

    private static void AddServerExtensions(
        CertificateRequest request,
        SubjectAlternativeNameBuilder sanBuilder,
        X509KeyUsageFlags keyUsage)
    {
        request.CertificateExtensions.Add(
            new X509BasicConstraintsExtension(certificateAuthority: false, hasPathLengthConstraint: false, pathLengthConstraint: 0, critical: true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(keyUsage, critical: true));
        request.CertificateExtensions.Add(
            new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], critical: false));
        request.CertificateExtensions.Add(sanBuilder.Build());
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, critical: false));
    }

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
