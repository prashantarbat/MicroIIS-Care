using MicronIISSSLManager.Models;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace MicronIISSSLManager.Services;

public sealed class CertificateService
{
    public IReadOnlyList<CertificateRecord> GetMachineCertificates()
    {
        var result = new List<CertificateRecord>();
        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly);
        foreach (var cert in store.Certificates.Cast<X509Certificate2>())
        {
            using (cert)
            {
                var dns = GetDnsNames(cert);
                var chainStatus = GetOfflineChainStatus(cert);
                result.Add(new CertificateRecord
                {
                    Thumbprint = cert.Thumbprint ?? "",
                    Subject = cert.Subject,
                    Issuer = cert.Issuer,
                    NotAfter = cert.NotAfter.ToString("yyyy-MM-dd"),
                    DnsNames = string.Join(", ", dns),
                    HasPrivateKey = cert.HasPrivateKey ? "Yes" : "No",
                    ChainStatus = chainStatus,
                    StoreName = "My"
                });
            }
        }
        return result.OrderBy(c => c.Subject).ToList();
    }

    public static bool CoversHost(X509Certificate2 cert, string host)
    {
        host = NormalizeHost(host);
        if (string.IsNullOrWhiteSpace(host)) return false;

        if (IPAddress.TryParse(host.Trim('[', ']'), out var hostIp))
        {
            foreach (var ext in cert.Extensions.OfType<X509SubjectAlternativeNameExtension>())
            {
                if (ext.EnumerateIPAddresses().Any(ip => ip.Equals(hostIp)))
                    return true;
            }
        }

        var names = GetDnsNames(cert).Select(n => n.ToLowerInvariant()).ToList();
        if (names.Count == 0 && cert.GetNameInfo(X509NameType.DnsName, false) is { Length: > 0 } cn)
            names.Add(cn.ToLowerInvariant());

        return names.Any(pattern => HostMatches(pattern, host));
    }

    public static bool HostMatches(string pattern, string host)
    {
        pattern = NormalizeHost(pattern);
        host = NormalizeHost(host);
        if (pattern.Length == 0 || host.Length == 0) return false;
        if (pattern == host) return true;
        if (!pattern.StartsWith("*.", StringComparison.Ordinal)) return false;

        var suffix = pattern[1..]; // .example.com
        if (!host.EndsWith(suffix, StringComparison.Ordinal)) return false;
        var left = host[..^suffix.Length];
        return left.Length > 0 && !left.Contains('.');
    }

    private static string NormalizeHost(string value)
    {
        var clean = (value ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        if (clean.Length == 0) return "";

        var wildcard = clean.StartsWith("*.", StringComparison.Ordinal);
        var domainPart = wildcard ? clean[2..] : clean;
        try
        {
            domainPart = new IdnMapping().GetAscii(domainPart).ToLowerInvariant();
        }
        catch (ArgumentException)
        {
            // Keep original value for labels IdnMapping rejects (e.g. underscores).
        }
        return wildcard ? "*." + domainPart : domainPart;
    }

    public static IReadOnlyList<string> GetDnsNames(X509Certificate2 cert)
    {
        var names = new List<string>();
        foreach (var ext in cert.Extensions.OfType<X509SubjectAlternativeNameExtension>())
            names.AddRange(ext.EnumerateDnsNames());
        return names.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>
    /// Builds the chain offline. Online revocation lookups would stall inventory and probe
    /// reporting and can hang on isolated servers, so revocation is never evaluated here.
    /// </summary>
    public static string GetOfflineChainStatus(X509Certificate2 cert)
    {
        using var chain = new X509Chain();
        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
        chain.ChainPolicy.RevocationFlag = X509RevocationFlag.ExcludeRoot;
        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.NoFlag;

        return chain.Build(cert)
            ? "Valid (revocation not checked)"
            : string.Join("; ", chain.ChainStatus.Select(s => s.Status.ToString()).Distinct());
    }
}
