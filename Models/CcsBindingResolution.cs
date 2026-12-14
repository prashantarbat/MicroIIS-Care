using System.ComponentModel;

namespace MicronIISSSLManager.Models;

/// <summary>
/// One IIS binding that uses the central certificate store, and the file IIS will try to load for
/// its host name. CCS bindings carry no certificate thumbprint: the certificate is resolved from the
/// store at handshake time, so this row is the only way to say what such a binding will serve.
/// </summary>
public sealed class CcsBindingResolution
{
    [DisplayName("Site")]
    public string SiteName { get; init; } = "";

    [DisplayName("Binding")]
    public string BindingInformation { get; init; } = "";

    [DisplayName("Host name")]
    public string HostName { get; init; } = "";

    [DisplayName("File IIS looks for")]
    public string ExpectedFile { get; init; } = "";

    [DisplayName("Resolved file")]
    public string ResolvedFile { get; init; } = "";

    [DisplayName("Resolution")]
    public string Status { get; init; } = "";

    /// <summary>True only when a readable, unexpired file was found whose certificate covers the host.</summary>
    public bool Ok { get; init; }
}
