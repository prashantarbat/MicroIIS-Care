using System.Globalization;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

/// <summary>
/// Cross-references LocalMachine\My certificates against IIS bindings and HTTP.sys mappings to
/// identify active, superseded, expired, and unused certificates, and safely removes unused ones
/// after saving a public reference copy.
/// </summary>
public static class CertificateHygieneService
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    public static IReadOnlyList<CertificateHygieneRow> Analyze(
        IReadOnlyList<CertificateRecord> certificates,
        IReadOnlyList<BindingRecord> bindings,
        HttpSysSslDiscovery httpSys,
        DateTime now)
    {
        var iisByThumb = bindings
            .Where(b => !string.IsNullOrWhiteSpace(b.CertificateThumbprint))
            .GroupBy(b => IisService.Normalize(b.CertificateThumbprint), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(
                g => g.Key,
                g => g.Select(b => $"{b.SiteName} ({b.BindingInformation})").Distinct().ToList(),
                StringComparer.OrdinalIgnoreCase);

        var httpByThumb = httpSys.Succeeded
            ? httpSys.Mappings
                .Where(m => !string.IsNullOrWhiteSpace(m.CertificateThumbprint))
                .GroupBy(m => IisService.Normalize(m.CertificateThumbprint), StringComparer.OrdinalIgnoreCase)
                .ToDictionary(
                    g => g.Key,
                    g => g.Select(m => m.Key).Distinct().ToList(),
                    StringComparer.OrdinalIgnoreCase)
            : new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);

        // Identify the newest expiry per (Subject, DnsNames) to flag older unused certs as Superseded.
        var newestByIdentity = certificates
            .GroupBy(c => $"{c.Subject.Trim()}|{c.DnsNames.Trim()}", StringComparer.OrdinalIgnoreCase)
            .ToDictionary(
                g => g.Key,
                g => g.Max(c => ParseDate(c.NotAfter) ?? DateTime.MinValue),
                StringComparer.OrdinalIgnoreCase);

        var rows = new List<CertificateHygieneRow>(certificates.Count);

        foreach (var cert in certificates)
        {
            var key = IisService.Normalize(cert.Thumbprint);
            var inIis = iisByThumb.TryGetValue(key, out var iisRefs) ? iisRefs : null;
            var inHttp = httpByThumb.TryGetValue(key, out var httpRefs) ? httpRefs : null;
            var inUse = (inIis is { Count: > 0 }) || (inHttp is { Count: > 0 });

            var expiry = ParseDate(cert.NotAfter);
            var isExpired = expiry is { } d && d.Date < now.Date;

            var identityKey = $"{cert.Subject.Trim()}|{cert.DnsNames.Trim()}";
            var isSuperseded = !inUse &&
                               expiry is { } certDate &&
                               newestByIdentity.TryGetValue(identityKey, out var maxDate) &&
                               maxDate > certDate;

            string usage;
            if (inIis is { Count: > 0 } && inHttp is { Count: > 0 })
                usage = isExpired ? "In use (EXPIRED)" : "In use (IIS + HTTP.sys)";
            else if (inIis is { Count: > 0 })
                usage = isExpired ? "In use in IIS (EXPIRED)" : "In use (IIS)";
            else if (inHttp is { Count: > 0 })
                usage = isExpired ? "In use in HTTP.sys (EXPIRED)" : "In use (HTTP.sys)";
            else if (isExpired)
                usage = "Expired (unused)";
            else if (isSuperseded)
                usage = "Superseded (unused)";
            else
                usage = "Unused";

            var usedByParts = new List<string>();
            if (inIis is { Count: > 0 })
                usedByParts.Add("IIS: " + string.Join(", ", inIis));
            if (inHttp is { Count: > 0 })
                usedByParts.Add("HTTP.sys: " + string.Join(", ", inHttp));

            rows.Add(new CertificateHygieneRow
            {
                Thumbprint = cert.Thumbprint,
                Subject = cert.Subject,
                Issuer = cert.Issuer,
                NotAfter = cert.NotAfter,
                DnsNames = cert.DnsNames,
                HasPrivateKey = cert.HasPrivateKey,
                ChainStatus = cert.ChainStatus,
                StoreName = cert.StoreName,
                Usage = usage,
                UsedBy = usedByParts.Count > 0 ? string.Join(" | ", usedByParts) : "(not referenced)",
                CanRemove = !inUse && httpSys.Succeeded,
                IsExpired = isExpired
            });
        }

        return rows;
    }

    /// <summary>
    /// Removes an unused certificate from LocalMachine\My after verifying live IIS/HTTP.sys state
    /// does not reference it and writing a public reference copy (.cer + metadata JSON, never a
    /// private key) to the backup folder.
    /// </summary>
    public static (bool Ok, string Message) RemoveUnusedMachineCertificate(
        string thumbprint,
        string storeName,
        string backupFolder)
    {
        var cleanThumb = IisService.Normalize(thumbprint);
        if (cleanThumb.Length == 0)
            return (false, "No certificate thumbprint specified.");

        var store = string.IsNullOrWhiteSpace(storeName) ? "My" : storeName;

        // Live safety re-check against both IIS and HTTP.sys.
        var bindings = new IisService().GetHttpsBindings();
        if (bindings.Any(b => IisService.Normalize(b.CertificateThumbprint) == cleanThumb))
            return (false, "This certificate is currently referenced by an IIS HTTPS binding and cannot be removed.");

        var httpSys = new HttpSysService().GetSslMappings();
        if (!httpSys.Succeeded)
            return (false, $"HTTP.sys mappings could not be verified ({httpSys.Error}); refusing to remove certificate safely.");

        if (httpSys.Mappings.Any(m => IisService.Normalize(m.CertificateThumbprint) == cleanThumb))
            return (false, "This certificate is currently served by an HTTP.sys mapping and cannot be removed.");

        using var x509Store = new X509Store(store, StoreLocation.LocalMachine);
        x509Store.Open(OpenFlags.ReadWrite);

        var target = x509Store.Certificates.Cast<X509Certificate2>()
            .FirstOrDefault(c => IisService.Normalize(c.Thumbprint) == cleanThumb);

        if (target is null)
            return (false, $"Certificate {thumbprint} is no longer in LocalMachine\\{store}.");

        using (target)
        {
            try
            {
                Directory.CreateDirectory(backupFolder);
                var prefix = $"removedcert-{DateTime.Now:yyyyMMdd-HHmmss-fff}-{cleanThumb[..Math.Min(8, cleanThumb.Length)]}";
                var cerPath = Path.Combine(backupFolder, $"{prefix}.cer");
                var metaPath = Path.Combine(backupFolder, $"{prefix}.json");

                File.WriteAllBytes(cerPath, target.RawData);
                File.WriteAllText(metaPath, JsonSerializer.Serialize(new
                {
                    RemovedLocal = DateTime.Now,
                    RemovedUtc = DateTime.UtcNow,
                    StoreName = store,
                    Thumbprint = target.Thumbprint,
                    Subject = target.Subject,
                    Issuer = target.Issuer,
                    NotBefore = target.NotBefore,
                    NotAfter = target.NotAfter,
                    HadPrivateKey = target.HasPrivateKey,
                    PublicCertificateBackup = cerPath
                }, JsonOptions));

                x509Store.Remove(target);
                return (true, $"Removed {target.Subject} ({target.Thumbprint}) from LocalMachine\\{store}. Public reference saved as {Path.GetFileName(cerPath)}.");
            }
            catch (Exception ex)
            {
                return (false, $"Failed to remove certificate: {ex.Message}");
            }
        }
    }

    public static (int RemovedCount, int FailedCount, IReadOnlyList<string> Details) RemoveAllExpiredUnusedCertificates(
        IReadOnlyList<CertificateHygieneRow> rows,
        string backupFolder)
    {
        var candidates = rows.Where(r => r.CanRemove && r.IsExpired).ToList();
        if (candidates.Count == 0)
            return (0, 0, Array.Empty<string>());

        var details = new List<string>(candidates.Count);
        var removed = 0;
        var failed = 0;

        foreach (var row in candidates)
        {
            var (ok, msg) = RemoveUnusedMachineCertificate(row.Thumbprint, row.StoreName, backupFolder);
            if (ok) removed++;
            else failed++;
            details.Add(msg);
        }

        return (removed, failed, details);
    }

    private static DateTime? ParseDate(string value) =>
        DateTime.TryParseExact(value, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var date)
            ? date
            : null;
}
