using System.ComponentModel;

namespace MicronIISSSLManager.Models;

/// <summary>
/// One grid row of the reconciliation between an IIS HTTPS binding and the HTTP.sys
/// mapping that actually serves it. Either side may be missing, and the column headers
/// state which side each value comes from.
/// </summary>
public sealed class SslMappingRow
{
    [DisplayName("HTTP.sys key")]
    public string Endpoint { get; init; } = "";

    [DisplayName("HTTP.sys key type")]
    public string EndpointType { get; init; } = "";

    [DisplayName("IIS binding")]
    public string IisBinding { get; init; } = "";

    [DisplayName("IIS SSL mode")]
    public string SslMode { get; init; } = "";

    [DisplayName("HTTP.sys serves")]
    public string ServedCertificate { get; init; } = "";

    [DisplayName("HTTP.sys store")]
    public string StoreName { get; init; } = "";

    [DisplayName("Central store")]
    public string CentralStore { get; init; } = "";

    [DisplayName("Reconciliation")]
    public string Status { get; init; } = "";
}
