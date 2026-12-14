using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

/// <summary>
/// Compares the IIS binding inventory with the HTTP.sys mappings so the app can show what
/// the server actually serves rather than only what IIS is configured to do.
/// </summary>
public static class SslMappingReconciler
{
    public static IReadOnlyList<SslMappingRow> Reconcile(
        IReadOnlyList<BindingRecord> bindings,
        HttpSysSslDiscovery discovery,
        bool iisInventoryAvailable)
    {
        var rows = new List<SslMappingRow>();

        if (!iisInventoryAvailable)
        {
            rows.AddRange(discovery.Mappings.Select(mapping => new SslMappingRow
            {
                Endpoint = mapping.Key,
                EndpointType = mapping.EndpointType,
                IisBinding = "(IIS inventory unavailable)",
                ServedCertificate = mapping.ServedCertificate,
                StoreName = mapping.StoreName,
                CentralStore = mapping.UsesCentralStore ? "Yes" : "",
                Status = "Not reconciled: IIS bindings could not be read."
            }));

            return rows;
        }

        var matchedKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var binding in bindings)
        {
            var (key, mapping) = FindMapping(binding, discovery.Mappings);

            if (mapping is not null)
                matchedKeys.Add(mapping.Key);

            rows.Add(new SslMappingRow
            {
                Endpoint = key,
                EndpointType = mapping?.EndpointType ?? ExpectedType(binding),
                IisBinding = $"{binding.SiteName} ({binding.DisplayHost})",
                SslMode = binding.SslMode,
                ServedCertificate = mapping?.ServedCertificate ?? "(no mapping)",
                StoreName = mapping?.StoreName ?? "",
                CentralStore = mapping is { UsesCentralStore: true } ? "Yes" : "",
                Status = Describe(binding, mapping)
            });
        }

        rows.AddRange(discovery.Mappings
            .Where(mapping => !matchedKeys.Contains(mapping.Key))
            .Select(mapping => new SslMappingRow
            {
                Endpoint = mapping.Key,
                EndpointType = mapping.EndpointType,
                IisBinding = "(no IIS binding uses this mapping)",
                ServedCertificate = mapping.ServedCertificate,
                StoreName = mapping.StoreName,
                CentralStore = mapping.UsesCentralStore ? "Yes" : "",
                Status = "Orphan mapping: HTTP.sys serves TLS here with no matching IIS binding."
            }));

        return rows
            .OrderBy(r => r.Endpoint, StringComparer.OrdinalIgnoreCase)
            .ThenBy(r => r.IisBinding, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    /// <summary>
    /// Returns true when the reconciled row represents a drift, missing mapping, or orphan mapping
    /// rather than a healthy matched or CCS binding.
    /// </summary>
    public static bool IsIssue(SslMappingRow row) =>
        !row.Status.StartsWith("Matched", StringComparison.Ordinal) &&
        !row.Status.StartsWith("CCS:", StringComparison.Ordinal);

    /// <summary>
    /// Identifies Visual Studio / IIS Express development SSL mappings (ports 44300-44399) and
    /// unrelated localhost tooling entries that are not bound in full IIS so operators can hide dev noise.
    /// </summary>
    public static bool IsDevNoise(SslMappingRow row)
    {
        var lastColon = row.Endpoint.LastIndexOf(':');
        if (lastColon < 0 || !int.TryParse(row.Endpoint[(lastColon + 1)..], out var port))
            return false;

        if (port is >= 44300 and <= 44399)
            return row.IisBinding.StartsWith("(", StringComparison.Ordinal);

        return false;
    }

    private static (string Key, HttpSysSslMapping? Mapping) FindMapping(
        BindingRecord binding,
        IReadOnlyList<HttpSysSslMapping> mappings)
    {
        var isCcs = (binding.SslFlags & 2) != 0;
        if (isCcs && !string.IsNullOrWhiteSpace(binding.HostName))
        {
            var scopedKey = HttpSysSslMapping.HostKey(binding.HostName, binding.Port);
            var scoped = mappings.FirstOrDefault(m =>
                m.Kind == HttpSysMappingKind.ScopedCentralCertificateStore &&
                string.Equals(m.Key, scopedKey, StringComparison.OrdinalIgnoreCase));
            if (scoped is not null)
                return (scopedKey, scoped);
        }

        var key = ExpectedKey(binding);
        var mapping = mappings.FirstOrDefault(m =>
            string.Equals(m.Key, key, StringComparison.OrdinalIgnoreCase));
        return (key, mapping);
    }

    /// <summary>
    /// The HTTP.sys key an IIS binding depends on. CCS bindings are registered centrally by
    /// port, so any site whose CCS binding uses that port resolves through the same entry.
    /// </summary>
    public static string ExpectedKey(BindingRecord binding)
    {
        var isCcs = (binding.SslFlags & 2) != 0;
        if (isCcs)
            return HttpSysSslMapping.CcsKey(binding.Port);

        var hasSni = (binding.SslFlags & 1) != 0 && !string.IsNullOrWhiteSpace(binding.HostName);
        return hasSni
            ? HttpSysSslMapping.HostKey(binding.HostName, binding.Port)
            : HttpSysSslMapping.IpKey(binding.IpAddress, binding.Port);
    }

    private static string ExpectedType(BindingRecord binding) =>
        (binding.SslFlags & 2) != 0 ? "Central certificate store (port)"
        : (binding.SslFlags & 1) != 0 ? "Hostname:port (SNI)"
        : "IP:port";

    private static string Describe(BindingRecord binding, HttpSysSslMapping? mapping)
    {
        var isCcs = (binding.SslFlags & 2) != 0;

        if (mapping is null)
            return isCcs
                ? $"No HTTP.sys central-store mapping for port {binding.Port} — TLS cannot complete for this binding."
                : "No HTTP.sys mapping — this binding cannot serve TLS.";

        if (isCcs)
            return mapping.UsesCentralStore
                ? "CCS: the certificate is resolved from the central store at handshake time."
                : "CCS binding, but HTTP.sys holds a direct certificate mapping for this key.";

        if (mapping.UsesCentralStore)
            return "HTTP.sys serves this key from the central store, but the IIS binding is not marked CCS.";

        if (string.IsNullOrWhiteSpace(mapping.CertificateThumbprint))
            return "HTTP.sys mapping records no certificate hash.";

        if (string.IsNullOrWhiteSpace(binding.CertificateThumbprint))
            return "Matched (the IIS binding records no hash; HTTP.sys is authoritative).";

        return IisService.Normalize(mapping.CertificateThumbprint) ==
               IisService.Normalize(binding.CertificateThumbprint)
            ? "Matched"
            : "MISMATCH — HTTP.sys serves a different certificate than the IIS binding records.";
    }
}
