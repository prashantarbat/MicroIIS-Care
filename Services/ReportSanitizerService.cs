using System.Net;
using System.Text.RegularExpressions;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

/// <summary>
/// Deterministically anonymizes internal server names, FQDNs, local paths, and non-loopback IP
/// addresses across compliance snapshots, findings, PDFs, and support diagnostic bundles so teams
/// can share troubleshooting packages externally without disclosing internal topology.
/// </summary>
public sealed partial class ReportSanitizerService
{
    private readonly Dictionary<string, string> _hostMap = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> _ipMap = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> _siteMap = new(StringComparer.OrdinalIgnoreCase);
    private int _hostSeq;
    private int _ipSeq;
    private int _siteSeq;

    [GeneratedRegex(@"\b(?:\d{1,3}\.){3}\d{1,3}\b")]
    private static partial Regex Ipv4Regex();

    [GeneratedRegex(@"\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,24}\b")]
    private static partial Regex DomainRegex();

    public string ScrubServer(string? serverName)
    {
        if (string.IsNullOrWhiteSpace(serverName))
            return "";
        return MapToken(_hostMap, serverName.Trim(), () => $"SERVER-{++_hostSeq:D2}");
    }

    public string ScrubHost(string? hostName)
    {
        if (string.IsNullOrWhiteSpace(hostName))
            return "";
        var trimmed = hostName.Trim();
        if (trimmed is "*" or "+" or "localhost" or "(no host name)")
            return trimmed;

        if (IPAddress.TryParse(trimmed.Trim('[', ']'), out var ip))
            return IPAddress.IsLoopback(ip) ? trimmed : MapToken(_ipMap, trimmed, () => $"192.0.2.{Math.Clamp(++_ipSeq, 1, 254)}");

        return MapToken(_hostMap, trimmed, () => $"site-{++_hostSeq:D2}.redacted.invalid");
    }

    public string ScrubSite(string? siteName)
    {
        if (string.IsNullOrWhiteSpace(siteName))
            return "";
        return MapToken(_siteMap, siteName.Trim(), () => $"Website-{++_siteSeq:D2}");
    }

    public string ScrubText(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
            return "";

        var result = text;
        // Pre-seed known mappings first (longest first to avoid partial substring collisions).
        foreach (var kvp in _hostMap.Concat(_siteMap).Concat(_ipMap).OrderByDescending(k => k.Key.Length))
        {
            if (kvp.Key.Length >= 3)
                result = Regex.Replace(result, Regex.Escape(kvp.Key), kvp.Value, RegexOptions.IgnoreCase);
        }

        result = Ipv4Regex().Replace(result, m =>
            IPAddress.TryParse(m.Value, out var ip) && IPAddress.IsLoopback(ip)
                ? m.Value
                : MapToken(_ipMap, m.Value, () => $"192.0.2.{Math.Clamp(++_ipSeq, 1, 254)}"));

        result = DomainRegex().Replace(result, m =>
            m.Value.EndsWith(".invalid", StringComparison.OrdinalIgnoreCase)
                ? m.Value
                : ScrubHost(m.Value));

        return result;
    }

    private static string MapToken(Dictionary<string, string> map, string raw, Func<string> allocator)
    {
        if (map.TryGetValue(raw, out var existing))
            return existing;

        var created = allocator();
        map[raw] = created;
        return created;
    }

    public ReportExportService.SnapshotInput SanitizeSnapshot(ReportExportService.SnapshotInput snap)
    {
        var redMachine = ScrubServer(snap.MachineName);

        var bindings = snap.Bindings.Select(b => new BindingRecord
        {
            SiteName = ScrubSite(b.SiteName),
            SiteId = b.SiteId,
            Protocol = b.Protocol,
            BindingInformation = ScrubBindingInfo(b.BindingInformation, b.IpAddress, b.Port, b.HostName),
            IpAddress = ScrubHost(b.IpAddress),
            Port = b.Port,
            HostName = ScrubHost(b.HostName),
            SslFlags = b.SslFlags,
            CertificateThumbprint = b.CertificateThumbprint,
            CertificateStore = b.CertificateStore,
            CertificateSubject = ScrubText(b.CertificateSubject),
            CertificateExpiry = b.CertificateExpiry,
            CertificateStatus = b.CertificateStatus,
            CertificateMismatchDetail = ScrubText(b.CertificateMismatchDetail),
            LiveTls = ScrubText(b.LiveTls),
            LiveTlsServed = ScrubText(b.LiveTlsServed),
            LiveTlsHostMatch = b.LiveTlsHostMatch,
            LiveTlsChainStatus = b.LiveTlsChainStatus,
            LiveTlsExpiry = b.LiveTlsExpiry,
            LiveTlsIssuer = b.LiveTlsIssuer,
            LiveTlsVersion = b.LiveTlsVersion,
            LiveTlsThumbprint = b.LiveTlsThumbprint,
            LiveTlsProbedAt = b.LiveTlsProbedAt,
            OcspStaplingStatus = b.OcspStaplingStatus
        }).ToList();

        var mappings = snap.Mappings.Select(m => new SslMappingRow
        {
            Endpoint = ScrubText(m.Endpoint),
            EndpointType = m.EndpointType,
            IisBinding = ScrubText(m.IisBinding),
            SslMode = m.SslMode,
            ServedCertificate = m.ServedCertificate,
            StoreName = m.StoreName,
            CentralStore = m.CentralStore,
            Status = ScrubText(m.Status)
        }).ToList();

        var certs = snap.Certificates.Select(c => new CertificateHygieneRow
        {
            Thumbprint = c.Thumbprint,
            Subject = ScrubText(c.Subject),
            Issuer = c.Issuer,
            NotAfter = c.NotAfter,
            DnsNames = ScrubText(c.DnsNames),
            HasPrivateKey = c.HasPrivateKey,
            ChainStatus = c.ChainStatus,
            StoreName = c.StoreName,
            Usage = c.Usage,
            UsedBy = ScrubText(c.UsedBy),
            CanRemove = c.CanRemove,
            IsExpired = c.IsExpired
        }).ToList();

        var ccs = new CcsState
        {
            Availability = snap.Ccs.Availability,
            StorePath = string.IsNullOrWhiteSpace(snap.Ccs.StorePath) ? "" : @"\\REDACTED-SHARE\CentralCerts",
            IdentityName = string.IsNullOrWhiteSpace(snap.Ccs.IdentityName) ? "" : "REDACTED_ACCOUNT",
            HasSharePassword = snap.Ccs.HasSharePassword,
            HasPrivateKeyPassword = snap.Ccs.HasPrivateKeyPassword,
            Detail = ScrubText(snap.Ccs.Detail)
        };

        var ccsBindings = snap.CcsBindings.Select(c => new CcsBindingResolution
        {
            SiteName = ScrubSite(c.SiteName),
            BindingInformation = ScrubText(c.BindingInformation),
            HostName = ScrubHost(c.HostName),
            ExpectedFile = ScrubText(c.ExpectedFile),
            ResolvedFile = ScrubText(c.ResolvedFile),
            Status = ScrubText(c.Status),
            Ok = c.Ok
        }).ToList();

        var renewals = snap.Renewals.Select(r => new RenewalRow
        {
            SiteName = ScrubSite(r.SiteName),
            BindingInformation = ScrubText(r.BindingInformation),
            HostName = ScrubHost(r.HostName),
            ServedBy = r.ServedBy,
            Certificate = ScrubText(r.Certificate),
            Expires = r.Expires,
            DaysLeft = r.DaysLeft,
            Due = r.Due,
            ProbeExpiry = r.ProbeExpiry,
            Verdict = r.Verdict,
            Handoff = ScrubText(r.Handoff),
            HandoffReady = r.HandoffReady,
            UsesCcs = r.UsesCcs,
            SortRank = r.SortRank,
            SortDays = r.SortDays
        }).ToList();

        var findings = snap.HealthFindings.Select(ScrubText).ToList();

        return new ReportExportService.SnapshotInput(
            snap.GeneratedLocal,
            redMachine,
            bindings,
            mappings,
            certs,
            ccs,
            ccsBindings,
            Array.Empty<CcsCertificateFile>(),
            renewals,
            findings);
    }

    public IReadOnlyList<HealthFinding> SanitizeFindings(IReadOnlyList<HealthFinding> findings) =>
        findings.Select(f => new HealthFinding
        {
            Severity = f.Severity,
            Category = f.Category,
            Target = ScrubText(f.Target),
            Message = ScrubText(f.Message),
            ActionLabel = f.ActionLabel,
            SuppressionActive = f.SuppressionActive,
            SuppressionText = f.SuppressionText,
            ActionKind = f.ActionKind,
            SiteName = ScrubSite(f.SiteName),
            BindingInformation = ScrubText(f.BindingInformation),
            EndpointKey = ScrubText(f.EndpointKey),
            HostName = ScrubHost(f.HostName),
            Thumbprint = f.Thumbprint
        }).ToList();

    private string ScrubBindingInfo(string raw, string ip, int port, string host)
    {
        if (string.IsNullOrWhiteSpace(raw))
            return raw;
        var cleanIp = string.IsNullOrWhiteSpace(ip) || ip == "*" ? "*" : ScrubHost(ip);
        var cleanHost = ScrubHost(host);
        return $"{cleanIp}:{port}:{cleanHost}";
    }
}
