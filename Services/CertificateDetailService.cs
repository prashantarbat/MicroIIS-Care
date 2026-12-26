using System.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

public sealed record OnlineRevocationBatchRow(
    string Thumbprint,
    string Subject,
    string Sites,
    bool HasRevoked,
    bool HasFailure,
    string Summary);

public sealed record CertificateDetails(
    string SourceLabel,
    string Subject,
    string Issuer,
    string Thumbprint,
    string SerialNumber,
    string ValidFrom,
    string ValidTo,
    string SignatureAlgorithm,
    string PublicKeyInfo,
    string HasPrivateKey,
    string KeyUsage,
    string EnhancedKeyUsage,
    IReadOnlyList<string> DnsNames,
    IReadOnlyList<string> ChainElements,
    string ChainSummary,
    IReadOnlyList<string> Warnings,
    byte[]? RawCertificate = null,
    string PrivateKeyAclSummary = "",
    bool PrivateKeyNeedsIisReadRepair = false);

/// <summary>
/// Extracts full diagnostic details (SANs, EKU, key algorithm/bit size, signature algorithm, and
/// offline chain elements) for any certificate in LocalMachine\My, a CCS store file, or handoff PFX.
/// </summary>
public static class CertificateDetailService
{
    private const string ServerAuthenticationOid = "1.3.6.1.5.5.7.3.1";

    public static CertificateDetails? FromMachineStore(string thumbprint, string storeName)
    {
        using var cert = IisService.FindCertificate(thumbprint, string.IsNullOrWhiteSpace(storeName) ? "My" : storeName);
        return cert is null ? null : Inspect(cert, $"LocalMachine\\{(string.IsNullOrWhiteSpace(storeName) ? "My" : storeName)}", keyInspected: true);
    }

    public static (CertificateDetails? Details, string Error) FromPfxFile(
        string path,
        string sourceLabel,
        SecureString? password = null)
    {
        if (!File.Exists(path))
            return (null, $"File does not exist: {path}");

        X509Certificate2? cert = null;
        var keyInspected = true;

        try
        {
            cert = X509CertificateLoader.LoadPkcs12FromFile(path, "", X509KeyStorageFlags.EphemeralKeySet);
        }
        catch (CryptographicException) when (password is { Length: > 0 })
        {
            try
            {
                cert = X509CertificateLoader.LoadPkcs12FromFile(path, PfxFile.Reveal(password), X509KeyStorageFlags.EphemeralKeySet);
            }
            catch (CryptographicException ex)
            {
                keyInspected = false;
                try { cert = X509CertificateLoader.LoadCertificateFromFile(path); }
                catch { return (null, $"Could not open PFX: {ex.Message}"); }
            }
        }
        catch (CryptographicException ex)
        {
            keyInspected = false;
            try { cert = X509CertificateLoader.LoadCertificateFromFile(path); }
            catch { return (null, $"Could not open PFX (password protected or invalid): {ex.Message}"); }
        }
        catch (Exception ex)
        {
            return (null, $"Could not read file: {ex.Message}");
        }

        using (cert)
        {
            return (Inspect(cert, sourceLabel, keyInspected), "");
        }
    }

    public static CertificateDetails Inspect(X509Certificate2 cert, string sourceLabel, bool keyInspected)
    {
        var dns = CertificateService.GetDnsNames(cert).ToList();
        if (dns.Count == 0 && cert.GetNameInfo(X509NameType.DnsName, false) is { Length: > 0 } cn)
            dns.Add(cn);

        var keyInfo = DescribePublicKey(cert, out var keyWarning);
        var sigAlg = cert.SignatureAlgorithm.FriendlyName ?? cert.SignatureAlgorithm.Value ?? "(unknown)";

        var keyUsageExt = cert.Extensions.OfType<X509KeyUsageExtension>().FirstOrDefault();
        var keyUsage = keyUsageExt is null ? "(not specified)" : keyUsageExt.KeyUsages.ToString();

        var ekuExt = cert.Extensions.OfType<X509EnhancedKeyUsageExtension>().FirstOrDefault();
        var ekuList = ekuExt is null
            ? new List<string>()
            : ekuExt.EnhancedKeyUsages.Cast<Oid>()
                .Select(o => string.IsNullOrWhiteSpace(o.FriendlyName) ? (o.Value ?? "") : $"{o.FriendlyName} ({o.Value})")
                .ToList();
        var ekuText = ekuList.Count > 0 ? string.Join(", ", ekuList) : "(none / unrestricted)";

        var hasServerAuth = ekuExt is null || ekuExt.EnhancedKeyUsages.Cast<Oid>()
            .Any(o => string.Equals(o.Value, ServerAuthenticationOid, StringComparison.Ordinal));

        var chainElements = new List<string>();
        string chainSummary;
        using (var chain = new X509Chain())
        {
            chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
            chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
            chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;

            var valid = chain.Build(cert);
            chainSummary = valid
                ? "Valid (revocation not checked)"
                : string.Join("; ", chain.ChainStatus.Select(s => s.Status.ToString()).Distinct());

            var idx = 0;
            foreach (var element in chain.ChainElements)
            {
                var status = element.ChainElementStatus.Length == 0
                    ? "OK"
                    : string.Join(", ", element.ChainElementStatus.Select(s => s.Status.ToString()));
                chainElements.Add($"[{idx++}] {element.Certificate.Subject}  (expires {element.Certificate.NotAfter:yyyy-MM-dd}) — {status}");
            }
        }

        var warnings = new List<string>();
        if (cert.NotAfter <= DateTime.Now)
            warnings.Add($"Certificate expired on {cert.NotAfter:yyyy-MM-dd HH:mm}.");
        else if (cert.NotBefore > DateTime.Now)
            warnings.Add($"Certificate is not yet valid until {cert.NotBefore:yyyy-MM-dd HH:mm}.");

        if (keyInspected && !cert.HasPrivateKey)
            warnings.Add("No private key is attached; IIS cannot serve TLS with this certificate.");

        if (!hasServerAuth)
            warnings.Add("Enhanced Key Usage does not include Server Authentication (1.3.6.1.5.5.7.3.1).");

        if (sigAlg.Contains("sha1", StringComparison.OrdinalIgnoreCase) ||
            sigAlg.Contains("md5", StringComparison.OrdinalIgnoreCase))
            warnings.Add($"Weak signature algorithm: {sigAlg}.");

        if (keyWarning.Length > 0)
            warnings.Add(keyWarning);

        if (dns.Count == 0)
            warnings.Add("Certificate has no SAN DNS names or Common Name DNS entry.");

        var aclSummary = "";
        var needsAclRepair = false;
        if (keyInspected && cert.HasPrivateKey && sourceLabel.StartsWith("LocalMachine", StringComparison.OrdinalIgnoreCase))
        {
            var acl = new PrivateKeyAclService().Inspect(cert);
            aclSummary = acl.Summary;
            if (!acl.IisReadable && !string.IsNullOrWhiteSpace(acl.KeyFilePath))
            {
                needsAclRepair = true;
                warnings.Add($"Private key permissions do not grant read access to IIS_IUSRS/NETWORK SERVICE ({acl.Summary}). Sites using this cert may fail TLS handshakes.");
            }
        }

        return new CertificateDetails(
            sourceLabel,
            cert.Subject,
            cert.Issuer,
            cert.Thumbprint ?? "",
            cert.SerialNumber ?? "",
            cert.NotBefore.ToString("yyyy-MM-dd HH:mm"),
            cert.NotAfter.ToString("yyyy-MM-dd HH:mm"),
            sigAlg,
            keyInfo,
            !keyInspected ? "Not inspected (password-protected)" : cert.HasPrivateKey ? "Yes" : "No",
            keyUsage,
            ekuText,
            dns,
            chainElements,
            chainSummary,
            warnings,
            cert.GetRawCertData(),
            aclSummary,
            needsAclRepair);
    }

    /// <summary>
    /// Performs an on-demand online CRL/OCSP revocation check with a bounded URL retrieval timeout
    /// so offline inventory remains fast while operators can still check revocation explicitly.
    /// </summary>
    public static Task<(bool RevokedOrFailed, string Summary, IReadOnlyList<string> Details)> CheckOnlineRevocationAsync(
        byte[] rawCertificate,
        CancellationToken cancellationToken = default)
    {
        return Task.Run(() =>
        {
            cancellationToken.ThrowIfCancellationRequested();
            using var cert = X509CertificateLoader.LoadCertificate(rawCertificate);
            using var chain = new X509Chain();
            chain.ChainPolicy.RevocationMode = X509RevocationMode.Online;
            chain.ChainPolicy.RevocationFlag = X509RevocationFlag.EntireChain;
            chain.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromSeconds(10);
            chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;

            var ok = chain.Build(cert);
            var lines = new List<string>();
            var hasRevoked = false;
            var hasOffline = false;

            var idx = 0;
            foreach (var el in chain.ChainElements)
            {
                var statuses = el.ChainElementStatus.Select(s => s.Status).ToList();
                if (statuses.Contains(X509ChainStatusFlags.Revoked)) hasRevoked = true;
                if (statuses.Contains(X509ChainStatusFlags.RevocationStatusUnknown) || statuses.Contains(X509ChainStatusFlags.OfflineRevocation))
                    hasOffline = true;

                var desc = statuses.Count == 0
                    ? "OK (not revoked)"
                    : string.Join(", ", el.ChainElementStatus.Select(s => $"{s.Status}: {s.StatusInformation.Trim()}"));
                lines.Add($"[{idx++}] {el.Certificate.Subject} — {desc}");
            }

            var summary = hasRevoked
                ? "REVOKED: One or more certificates in the chain reported Revoked via CRL/OCSP."
                : ok
                    ? "Valid (online CRL/OCSP passed)"
                    : hasOffline
                        ? "Online revocation endpoint unreachable or inconclusive: " + string.Join("; ", chain.ChainStatus.Select(s => s.Status.ToString()).Distinct())
                        : "Chain validation failed: " + string.Join("; ", chain.ChainStatus.Select(s => s.Status.ToString()).Distinct());

            return (!ok, summary, (IReadOnlyList<string>)lines);
        }, cancellationToken);
    }

    public static async Task<IReadOnlyList<OnlineRevocationBatchRow>> CheckOnlineRevocationBatchAsync(
        IReadOnlyList<BindingRecord> bindings,
        CancellationToken cancellationToken = default)
    {
        var grouped = bindings
            .Where(b => (b.SslFlags & 2) == 0 && !string.IsNullOrWhiteSpace(b.CertificateThumbprint))
            .GroupBy(b => IisService.Normalize(b.CertificateThumbprint), StringComparer.OrdinalIgnoreCase)
            .ToList();

        var results = new List<OnlineRevocationBatchRow>(grouped.Count);
        using var gate = new SemaphoreSlim(4);

        var tasks = grouped.Select(async g =>
        {
            await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                var first = g.First();
                var sites = string.Join(", ", g.Select(b => $"{b.SiteName} ({b.DisplayHost})").Distinct(StringComparer.OrdinalIgnoreCase));
                using var cert = IisService.FindCertificate(first.CertificateThumbprint, string.IsNullOrWhiteSpace(first.CertificateStore) ? "My" : first.CertificateStore);
                if (cert is null)
                {
                    return new OnlineRevocationBatchRow(
                        first.CertificateThumbprint,
                        first.CertificateSubject,
                        sites,
                        HasRevoked: false,
                        HasFailure: true,
                        Summary: "Certificate missing from LocalMachine store.");
                }

                var (hasFailure, summary, _) = await CheckOnlineRevocationAsync(cert.RawData, cancellationToken).ConfigureAwait(false);
                var hasRevoked = summary.StartsWith("REVOKED", StringComparison.OrdinalIgnoreCase);
                return new OnlineRevocationBatchRow(
                    cert.Thumbprint ?? first.CertificateThumbprint,
                    cert.Subject,
                    sites,
                    hasRevoked,
                    hasFailure,
                    summary);
            }
            finally
            {
                gate.Release();
            }
        });

        results.AddRange(await Task.WhenAll(tasks).ConfigureAwait(false));
        return results.OrderByDescending(r => r.HasRevoked).ThenByDescending(r => r.HasFailure).ToList();
    }

    public static (bool Ok, int ImportedCount, string Message) ImportIntermediateCertificateToMachineCa(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
            return (false, 0, "Selected intermediate certificate file was not found.");

        try
        {
            var ext = Path.GetExtension(filePath);
            var certs = new X509Certificate2Collection();
            var rawText = ext.Equals(".pem", StringComparison.OrdinalIgnoreCase) ||
                          ext.Equals(".crt", StringComparison.OrdinalIgnoreCase) ||
                          ext.Equals(".cer", StringComparison.OrdinalIgnoreCase)
                ? File.ReadAllText(filePath)
                : "";

            if (rawText.Contains("-----BEGIN CERTIFICATE-----", StringComparison.Ordinal))
            {
                certs.ImportFromPem(rawText);
            }
            else if (ext.Equals(".p7b", StringComparison.OrdinalIgnoreCase) || ext.Equals(".p7c", StringComparison.OrdinalIgnoreCase))
            {
                var signed = new System.Security.Cryptography.Pkcs.SignedCms();
                signed.Decode(File.ReadAllBytes(filePath));
                foreach (var c in signed.Certificates)
                    certs.Add(c);
            }
            else
            {
                certs.Add(X509CertificateLoader.LoadCertificateFromFile(filePath));
            }

            if (certs.Count == 0)
                return (false, 0, "No certificates were found inside the selected file.");

            using var caStore = new X509Store(StoreName.CertificateAuthority, StoreLocation.LocalMachine);
            caStore.Open(OpenFlags.ReadWrite);
            var imported = 0;
            try
            {
                foreach (var cert in certs)
                {
                    caStore.Add(cert);
                    imported++;
                }
            }
            finally
            {
                foreach (var cert in certs)
                    cert.Dispose();
            }

            return (true, imported, $"Imported {imported} certificate(s) into Windows LocalMachine\\CA (Intermediate Certification Authorities).");
        }
        catch (Exception ex) when (ex is CryptographicException or IOException or UnauthorizedAccessException)
        {
            return (false, 0, $"Could not import intermediate certificate: {ex.Message}");
        }
    }

    private static string DescribePublicKey(X509Certificate2 cert, out string warning)
    {
        warning = "";
        try
        {
            using var rsa = cert.GetRSAPublicKey();
            if (rsa is not null)
            {
                if (rsa.KeySize < 2048)
                    warning = $"RSA key size {rsa.KeySize} bits is below modern 2048-bit baseline.";
                return $"RSA {rsa.KeySize}-bit";
            }

            using var ecdsa = cert.GetECDsaPublicKey();
            if (ecdsa is not null)
            {
                return $"ECDSA {ecdsa.KeySize}-bit";
            }

            return cert.PublicKey.Oid.FriendlyName ?? cert.PublicKey.Oid.Value ?? "(unknown)";
        }
        catch
        {
            return "(unavailable)";
        }
    }
}
