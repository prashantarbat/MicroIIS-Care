using System.ComponentModel;

namespace MicronIISSSLManager.Models;

public sealed class BindingRecord
{
    [DisplayName("Site")]
    public string SiteName { get; init; } = "";

    [DisplayName("Site ID")]
    public long SiteId { get; init; }

    [Browsable(false)]
    public string Protocol { get; init; } = "";

    [DisplayName("Binding")]
    public string BindingInformation { get; init; } = "";

    [DisplayName("IP")]
    public string IpAddress { get; init; } = "";

    [DisplayName("Port")]
    public int Port { get; init; }

    [DisplayName("Host name")]
    public string HostName { get; init; } = "";

    [DisplayName("SSL flags")]
    public int SslFlags { get; init; }

    [DisplayName("SSL mode")]
    public string SslMode => (SslFlags & 2) != 0
        ? ((SslFlags & 1) != 0 ? "CCS + SNI" : "CCS")
        : ((SslFlags & 1) != 0 ? "SNI" : "IP-based / no SNI");

    [DisplayName("Thumbprint")]
    public string CertificateThumbprint { get; init; } = "";

    [DisplayName("Store")]
    public string CertificateStore { get; init; } = "";

    [DisplayName("Subject")]
    public string CertificateSubject { get; init; } = "";

    [DisplayName("Expires")]
    public string CertificateExpiry { get; init; } = "";

    [DisplayName("Cert status")]
    public string CertificateStatus { get; init; } = "";

    [Browsable(false)]
    public string CertificateMismatchDetail { get; init; } = "";

    [Browsable(false)]
    public string DisplayHost => string.IsNullOrWhiteSpace(HostName) ? "(no host name)" : HostName;

    /// <summary>Outcome of the live TLS probe, empty until the probe has run.</summary>
    [DisplayName("TLS verify")]
    public string LiveTls { get; set; } = "";

    /// <summary>Certificate the server actually presented to a TLS client.</summary>
    [DisplayName("TLS served cert")]
    public string LiveTlsServed { get; set; } = "";

    [DisplayName("TLS host name")]
    public string LiveTlsHostMatch { get; set; } = "";

    [DisplayName("TLS chain")]
    public string LiveTlsChainStatus { get; set; } = "";

    [DisplayName("TLS expiry")]
    public string LiveTlsExpiry { get; set; } = "";

    [DisplayName("TLS issuer")]
    public string LiveTlsIssuer { get; set; } = "";

    [Browsable(false)]
    public string LiveTlsVersion { get; set; } = "";

    [Browsable(false)]
    public string LiveTlsThumbprint { get; set; } = "";

    [Browsable(false)]
    public DateTime? LiveTlsProbedAt { get; set; }

    [DisplayName("OCSP stapling")]
    public string OcspStaplingStatus { get; init; } = "";

    [Browsable(false)]
    public string AppPoolName { get; init; } = "";

    [Browsable(false)]
    public string AppPoolState { get; init; } = "";

    [Browsable(false)]
    public string AppPoolIdentity { get; init; } = "";
}
