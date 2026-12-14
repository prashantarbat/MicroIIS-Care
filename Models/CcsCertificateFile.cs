using System.ComponentModel;

namespace MicronIISSSLManager.Models;

/// <summary>
/// One PFX file found in the central certificate store. IIS matches these files by host name
/// (<c>contoso.com.pfx</c>, wildcard <c>_.contoso.com.pfx</c>), never by thumbprint, so the
/// filename verdict matters as much as the certificate contents.
/// </summary>
public sealed class CcsCertificateFile
{
    [DisplayName("File name")]
    public string FileName { get; init; } = "";

    [DisplayName("Naming")]
    public string Naming { get; init; } = "";

    [DisplayName("Subject")]
    public string Subject { get; init; } = "";

    [DisplayName("DNS names")]
    public string DnsNames { get; init; } = "";

    [DisplayName("Thumbprint")]
    public string Thumbprint { get; init; } = "";

    [DisplayName("Expires")]
    public string Expires { get; init; } = "";

    [DisplayName("Private key")]
    public string HasPrivateKey { get; init; } = "";

    [DisplayName("Last write")]
    public string LastWrite { get; init; } = "";

    [DisplayName("Status")]
    public string Status { get; init; } = "";

    /// <summary>DNS names the file's certificate covers, lower case, wildcards as <c>*.x</c>.</summary>
    public IReadOnlyList<string> Names { get; init; } = Array.Empty<string>();

    public bool HasNames => Names.Count > 0;
}
