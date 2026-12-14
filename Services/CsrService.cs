using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

public sealed record CsrSpec(
    string CommonName,
    IReadOnlyList<string> DnsNames,
    string Algorithm,
    int KeySize,
    string Organization,
    string OrganizationalUnit,
    string Locality,
    string State,
    string Country,
    string FriendlyName);

/// <summary>
/// Generates RFC 2986 PEM certificate signing requests backed by a LocalMachine CNG key container
/// (non-exportable machine key) and completes issued .cer/.crt/.p7b responses directly into
/// LocalMachine\My (plus intermediate CAs into LocalMachine\CA when completing a PKCS#7 bundle).
/// </summary>
public sealed class CsrService
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true, PropertyNameCaseInsensitive = true };

    public static string DefaultPendingFolder => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "MICRON",
        "IIS-SSL-Manager",
        "PendingRequests");

    private readonly string _pendingFolder;

    public CsrService(string? pendingFolder = null)
    {
        _pendingFolder = string.IsNullOrWhiteSpace(pendingFolder) ? DefaultPendingFolder : pendingFolder;
    }

    public string PendingFolder => _pendingFolder;

    public (PendingCsrRecord Record, string Pem) GenerateCsr(
        CsrSpec spec,
        string? outputCsrPath = null,
        bool machineKey = true)
    {
        var cn = spec.CommonName.Trim();
        if (string.IsNullOrWhiteSpace(cn))
            throw new ArgumentException("Common Name (CN) is required.");

        var sans = spec.DnsNames
            .Select(n => n.Trim())
            .Where(n => n.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (!sans.Contains(cn, StringComparer.OrdinalIgnoreCase))
            sans.Insert(0, cn);

        var id = Guid.NewGuid().ToString("N")[..12];
        var containerName = $"MICRON-IIS-CSR-{DateTime.UtcNow:yyyyMMddHHmmss}-{id}";
        var algoUpper = (spec.Algorithm ?? "RSA").Trim().ToUpperInvariant();

        var subject = BuildDistinguishedName(cn, spec);
        string pem;
        string spkiSha256;
        string algoDisplay;

        var keyParams = new CngKeyCreationParameters
        {
            ExportPolicy = CngExportPolicies.None,
            KeyUsage = CngKeyUsages.AllUsages,
            Provider = CngProvider.MicrosoftSoftwareKeyStorageProvider,
            KeyCreationOptions = machineKey ? CngKeyCreationOptions.MachineKey : CngKeyCreationOptions.None
        };

        if (algoUpper.StartsWith("ECDSA", StringComparison.Ordinal))
        {
            var curveName = spec.KeySize >= 384 ? "P384" : "P256";
            keyParams.Parameters.Add(new CngProperty("Length", BitConverter.GetBytes(spec.KeySize >= 384 ? 384 : 256), CngPropertyOptions.None));
            var cngAlgo = spec.KeySize >= 384 ? CngAlgorithm.ECDsaP384 : CngAlgorithm.ECDsaP256;
            using var key = CngKey.Create(cngAlgo, containerName, keyParams);
            using var ecdsa = new ECDsaCng(key);
            var req = CreateRequest(subject, ecdsa, sans);
            pem = req.CreateSigningRequestPem();
            spkiSha256 = Convert.ToHexString(SHA256.HashData(ecdsa.ExportSubjectPublicKeyInfo()));
            algoDisplay = $"ECDSA {curveName}";
        }
        else
        {
            var bits = spec.KeySize switch { >= 4096 => 4096, >= 3072 => 3072, _ => 2048 };
            keyParams.Parameters.Add(new CngProperty("Length", BitConverter.GetBytes(bits), CngPropertyOptions.None));
            using var key = CngKey.Create(CngAlgorithm.Rsa, containerName, keyParams);
            using var rsa = new RSACng(key);
            var req = CreateRequest(subject, rsa, sans);
            pem = req.CreateSigningRequestPem();
            spkiSha256 = Convert.ToHexString(SHA256.HashData(rsa.ExportSubjectPublicKeyInfo()));
            algoDisplay = $"RSA {bits}";
        }

        Directory.CreateDirectory(_pendingFolder);
        var safeHost = SanitizeFileName(cn);
        var finalCsrPath = string.IsNullOrWhiteSpace(outputCsrPath)
            ? Path.Combine(_pendingFolder, $"{safeHost}-{id}.csr")
            : outputCsrPath.Trim();

        var csrDir = Path.GetDirectoryName(finalCsrPath);
        if (!string.IsNullOrWhiteSpace(csrDir))
            Directory.CreateDirectory(csrDir);
        File.WriteAllText(finalCsrPath, pem, Encoding.ASCII);

        var recordPath = Path.Combine(_pendingFolder, $"csr-{id}.json");
        var record = new PendingCsrRecord
        {
            Id = id,
            CommonName = cn,
            DnsNames = string.Join(", ", sans),
            KeyAlgorithm = algoDisplay,
            CreatedUtc = DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss"),
            CsrPath = finalCsrPath,
            KeyContainerName = containerName,
            PublicKeySpkiSha256 = spkiSha256,
            RecordPath = recordPath,
            FriendlyName = string.IsNullOrWhiteSpace(spec.FriendlyName) ? $"{cn} ({DateTime.Now:yyyy-MM-dd})" : spec.FriendlyName.Trim()
        };

        File.WriteAllText(recordPath, JsonSerializer.Serialize(record, JsonOptions));
        return (record, pem);
    }

    public IReadOnlyList<PendingCsrRecord> GetPendingRequests()
    {
        if (!Directory.Exists(_pendingFolder))
            return Array.Empty<PendingCsrRecord>();

        var rows = new List<PendingCsrRecord>();
        foreach (var file in Directory.EnumerateFiles(_pendingFolder, "csr-*.json"))
        {
            try
            {
                var rec = JsonSerializer.Deserialize<PendingCsrRecord>(File.ReadAllText(file), JsonOptions);
                if (rec is not null)
                    rows.Add(rec);
            }
            catch
            {
                // Skip corrupt metadata.
            }
        }
        return rows.OrderByDescending(r => r.CreatedUtc, StringComparer.Ordinal).ToList();
    }

    /// <summary>
    /// Validates that <paramref name="issuedCertPath"/> matches the pending CSR public key,
    /// binds the stored LocalMachine CNG private key, installs into LocalMachine\My (plus any
    /// intermediate certificates from .p7b bundles into LocalMachine\CA), and cleans up the pending record.
    /// </summary>
    public (bool Ok, string Thumbprint, string Summary) CompletePendingRequest(
        PendingCsrRecord pending,
        string issuedCertPath,
        bool machineKey = true)
    {
        if (!File.Exists(issuedCertPath))
            return (false, "", $"Issued certificate file not found: {issuedCertPath}");

        var bundle = new X509Certificate2Collection();
        if (X509Certificate2.GetCertContentType(issuedCertPath) == X509ContentType.Cert)
        {
            bundle.Add(X509CertificateLoader.LoadCertificateFromFile(issuedCertPath));
        }
        else
        {
#pragma warning disable SYSLIB0057 // .NET 10 X509CertificateLoader does not yet load multi-cert PKCS#7 (.p7b) bundles directly without external Pkcs package
            bundle.Import(issuedCertPath);
#pragma warning restore SYSLIB0057
        }
        if (bundle.Count == 0)
            return (false, "", "The selected file contained no X.509 certificates.");

        try
        {
            var leaf = bundle.Cast<X509Certificate2>()
                .FirstOrDefault(c => ComputeSpkiSha256(c).Equals(pending.PublicKeySpkiSha256, StringComparison.OrdinalIgnoreCase));

            if (leaf is null)
            {
                return (false, "",
                    $"The issued certificate's public key does not match pending CSR '{pending.CommonName}' ({pending.Id}). " +
                    "Verify you selected the certificate issued for this exact CSR.");
            }

            var openOptions = machineKey ? CngKeyOpenOptions.MachineKey : CngKeyOpenOptions.None;
            if (!CngKey.Exists(pending.KeyContainerName, CngProvider.MicrosoftSoftwareKeyStorageProvider, openOptions))
            {
                return (false, "",
                    $"Private key container '{pending.KeyContainerName}' could not be found. " +
                    "Complete the CSR on the same machine where it was generated.");
            }

            using var key = CngKey.Open(pending.KeyContainerName, CngProvider.MicrosoftSoftwareKeyStorageProvider, openOptions);
            using var bound = AttachPrivateKey(leaf, key);
            if (!string.IsNullOrWhiteSpace(pending.FriendlyName))
                bound.FriendlyName = pending.FriendlyName;

            using var myStore = new X509Store(StoreName.My, StoreLocation.LocalMachine);
            myStore.Open(OpenFlags.ReadWrite);
            myStore.Add(bound);

            var intermediatesAdded = 0;
            var intermediates = bundle.Cast<X509Certificate2>()
                .Where(c => !string.Equals(c.Thumbprint, leaf.Thumbprint, StringComparison.OrdinalIgnoreCase))
                .ToList();

            if (intermediates.Count > 0)
            {
                using var caStore = new X509Store(StoreName.CertificateAuthority, StoreLocation.LocalMachine);
                caStore.Open(OpenFlags.ReadWrite);
                foreach (var extra in intermediates)
                {
                    if (!string.Equals(extra.Subject, extra.Issuer, StringComparison.OrdinalIgnoreCase))
                    {
                        caStore.Add(extra);
                        intermediatesAdded++;
                    }
                }
            }

            if (File.Exists(pending.RecordPath))
                File.Delete(pending.RecordPath);

            var msg = $"Installed certificate {bound.Subject} ({bound.Thumbprint}) with machine private key into LocalMachine\\My" +
                      (intermediatesAdded > 0 ? $" (+{intermediatesAdded} intermediate CA cert(s) into LocalMachine\\CA)." : ".");
            return (true, bound.Thumbprint, msg);
        }
        finally
        {
            foreach (var c in bundle)
                c.Dispose();
        }
    }

    public static void DeletePendingRecord(PendingCsrRecord pending)
    {
        if (File.Exists(pending.RecordPath))
            File.Delete(pending.RecordPath);
    }

    private static X509Certificate2 AttachPrivateKey(X509Certificate2 leaf, CngKey key)
    {
        if (key.AlgorithmGroup == CngAlgorithmGroup.ECDsa)
        {
            using var ecdsa = new ECDsaCng(key);
            return leaf.CopyWithPrivateKey(ecdsa);
        }

        using var rsa = new RSACng(key);
        return leaf.CopyWithPrivateKey(rsa);
    }

    private static string ComputeSpkiSha256(X509Certificate2 cert)
    {
        using var rsa = cert.GetRSAPublicKey();
        if (rsa is not null)
            return Convert.ToHexString(SHA256.HashData(rsa.ExportSubjectPublicKeyInfo()));
        using var ecdsa = cert.GetECDsaPublicKey();
        if (ecdsa is not null)
            return Convert.ToHexString(SHA256.HashData(ecdsa.ExportSubjectPublicKeyInfo()));
        return "";
    }

    private static CertificateRequest CreateRequest(X500DistinguishedName subject, RSA rsa, IReadOnlyList<string> sans)
    {
        var req = new CertificateRequest(subject, rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        AddStandardExtensions(req, sans, isEcdsa: false);
        return req;
    }

    private static CertificateRequest CreateRequest(X500DistinguishedName subject, ECDsa ecdsa, IReadOnlyList<string> sans)
    {
        var req = new CertificateRequest(subject, ecdsa, HashAlgorithmName.SHA256);
        AddStandardExtensions(req, sans, isEcdsa: true);
        return req;
    }

    private static void AddStandardExtensions(CertificateRequest req, IReadOnlyList<string> sans, bool isEcdsa)
    {
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(
            isEcdsa ? X509KeyUsageFlags.DigitalSignature : (X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment),
            false));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(
            new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, false));

        var san = new SubjectAlternativeNameBuilder();
        foreach (var host in sans)
            san.AddDnsName(host);
        req.CertificateExtensions.Add(san.Build());
    }

    private static X500DistinguishedName BuildDistinguishedName(string cn, CsrSpec s)
    {
        var builder = new X500DistinguishedNameBuilder();
        builder.AddCommonName(cn);
        if (!string.IsNullOrWhiteSpace(s.OrganizationalUnit)) builder.AddOrganizationalUnitName(s.OrganizationalUnit.Trim());
        if (!string.IsNullOrWhiteSpace(s.Organization)) builder.AddOrganizationName(s.Organization.Trim());
        if (!string.IsNullOrWhiteSpace(s.Locality)) builder.AddLocalityName(s.Locality.Trim());
        if (!string.IsNullOrWhiteSpace(s.State)) builder.AddStateOrProvinceName(s.State.Trim());
        if (!string.IsNullOrWhiteSpace(s.Country)) builder.AddCountryOrRegion(s.Country.Trim());
        return builder.Build();
    }

    private static string SanitizeFileName(string value)
    {
        var invalid = Path.GetInvalidFileNameChars();
        return new string(value.Select(ch => invalid.Contains(ch) ? '_' : ch).ToArray());
    }
}
