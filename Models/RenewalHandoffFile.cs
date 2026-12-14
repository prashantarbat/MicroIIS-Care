using System.ComponentModel;

namespace MicronIISSSLManager.Models;

/// <summary>
/// One PFX an external renewal client left in the handoff folder. The app never writes to that folder
/// and never renews anything itself: it reads what is there, says whether the certificate is usable
/// for the host the file names, and plans the CCS write the operator can then commit.
/// </summary>
public sealed class RenewalHandoffFile
{
    [DisplayName("File")]
    public string FileName { get; init; } = "";

    /// <summary>Host the file names, from <c>host.pfx</c> or the wildcard <c>_.domain.pfx</c>.</summary>
    [DisplayName("Host")]
    public string HostName { get; init; } = "";

    [DisplayName("Subject")]
    public string Subject { get; init; } = "";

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

    public string FilePath { get; init; } = "";

    /// <summary>True only when the certificate was read, has a private key, is unexpired and covers its host.</summary>
    public bool Usable { get; init; }
}
