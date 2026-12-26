using System.ComponentModel;

namespace MicronIISSSLManager.Models;

public sealed class FarmBindingRow
{
    [DisplayName("Server")]
    public string ServerName { get; init; } = "";

    [DisplayName("Site")]
    public string SiteName { get; init; } = "";

    [DisplayName("Binding")]
    public string BindingInformation { get; init; } = "";

    [DisplayName("Host name")]
    public string HostName { get; init; } = "";

    [DisplayName("SSL mode")]
    public string SslMode { get; init; } = "";

    [DisplayName("Thumbprint")]
    public string CertificateThumbprint { get; init; } = "";

    [DisplayName("Expires")]
    public string CertificateExpiry { get; init; } = "";

    [DisplayName("Cert status")]
    public string CertificateStatus { get; init; } = "";

    [DisplayName("CCS state")]
    public string CcsStatus { get; init; } = "";

    [DisplayName("Farm consistency")]
    public string Consistency { get; set; } = "";

    [DisplayName("Direct node TLS")]
    public string DirectTlsStatus { get; set; } = "";

    [Browsable(false)]
    public string DirectTlsThumbprint { get; set; } = "";
}
