using System.ComponentModel;

namespace MicronIISSSLManager.Models;

public sealed class PendingCsrRecord
{
    [DisplayName("Common Name")]
    public string CommonName { get; init; } = "";

    [DisplayName("DNS SANs")]
    public string DnsNames { get; init; } = "";

    [DisplayName("Algorithm")]
    public string KeyAlgorithm { get; init; } = "";

    [DisplayName("Created UTC")]
    public string CreatedUtc { get; init; } = "";

    [DisplayName("CSR File")]
    public string CsrPath { get; init; } = "";

    [Browsable(false)]
    public string Id { get; init; } = "";

    [Browsable(false)]
    public string KeyContainerName { get; init; } = "";

    [Browsable(false)]
    public string PublicKeySpkiSha256 { get; init; } = "";

    [Browsable(false)]
    public string RecordPath { get; init; } = "";

    [Browsable(false)]
    public string FriendlyName { get; init; } = "";
}
