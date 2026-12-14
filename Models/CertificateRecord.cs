namespace MicronIISSSLManager.Models;

public sealed class CertificateRecord
{
    public string Thumbprint { get; init; } = "";
    public string Subject { get; init; } = "";
    public string Issuer { get; init; } = "";
    public string NotAfter { get; init; } = "";
    public string DnsNames { get; init; } = "";
    public string HasPrivateKey { get; init; } = "";
    public string ChainStatus { get; init; } = "";
    public string StoreName { get; init; } = "";
    public string Display => $"{Subject} | {Thumbprint} | expires {NotAfter}";
}
