namespace MicronIISSSLManager.Models;

/// <summary>
/// Outcome of a real TLS handshake against a discovered binding, describing the
/// certificate the server actually presented to a client.
/// </summary>
public sealed class TlsProbeResult
{
    public string Target { get; init; } = "";

    public string HostName { get; init; } = "";

    public int Port { get; init; }

    public string Address { get; init; } = "";

    public string ServedSubject { get; init; } = "";

    public string ServedThumbprint { get; init; } = "";

    public string ServedIssuer { get; init; } = "";

    public string Expiry { get; init; } = "";

    public string HostNameMatch { get; init; } = "";

    public string ChainStatus { get; init; } = "";

    public string TlsVersion { get; init; } = "";

    public string Status { get; init; } = "";

    public string Error { get; init; } = "";

    public bool Succeeded => Error.Length == 0;

    public string ServedDisplay => Succeeded
        ? $"{ServedSubject} | {ServedThumbprint}"
        : "";
}
