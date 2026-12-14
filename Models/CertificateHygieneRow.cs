using System.ComponentModel;

namespace MicronIISSSLManager.Models;

/// <summary>
/// One LocalMachine\My certificate enriched with whether any IIS binding or HTTP.sys mapping uses it,
/// so expired or superseded certificates can be spotted and safely cleaned up.
/// </summary>
public sealed class CertificateHygieneRow
{
    [DisplayName("Thumbprint")]
    public string Thumbprint { get; init; } = "";

    [DisplayName("Subject")]
    public string Subject { get; init; } = "";

    [DisplayName("Issuer")]
    public string Issuer { get; init; } = "";

    [DisplayName("Expires")]
    public string NotAfter { get; init; } = "";

    [DisplayName("DNS names")]
    public string DnsNames { get; init; } = "";

    [DisplayName("Private key")]
    public string HasPrivateKey { get; init; } = "";

    [DisplayName("Chain")]
    public string ChainStatus { get; init; } = "";

    [DisplayName("Store")]
    public string StoreName { get; init; } = "";

    [DisplayName("Usage")]
    public string Usage { get; init; } = "";

    [DisplayName("Used by")]
    public string UsedBy { get; init; } = "";

    [Browsable(false)]
    public bool CanRemove { get; init; }

    [Browsable(false)]
    public bool IsExpired { get; init; }

    [Browsable(false)]
    public string Display => $"{Subject} | {Thumbprint} | expires {NotAfter}";

    public CertificateRecord ToRecord() => new()
    {
        Thumbprint = Thumbprint,
        Subject = Subject,
        Issuer = Issuer,
        NotAfter = NotAfter,
        DnsNames = DnsNames,
        HasPrivateKey = HasPrivateKey,
        ChainStatus = ChainStatus,
        StoreName = StoreName
    };
}
