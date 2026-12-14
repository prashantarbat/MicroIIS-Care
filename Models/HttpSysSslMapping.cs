namespace MicronIISSSLManager.Models;

public enum HttpSysMappingKind
{
    IpPort = 1,
    HostnamePort = 2,
    CentralCertificateStore = 3,
    ScopedCentralCertificateStore = 4
}

/// <summary>
/// One SSL certificate binding as registered with HTTP.sys, which is what actually
/// terminates TLS. IIS bindings are a separate record and can disagree with these.
/// </summary>
public sealed class HttpSysSslMapping
{
    /// <summary>Canonical key: <c>ip:port</c>, <c>hostname:port</c>, or <c>ccs:port</c>.</summary>
    public string Key { get; init; } = "";

    public HttpSysMappingKind Kind { get; init; } = HttpSysMappingKind.IpPort;

    public string IpAddress { get; init; } = "";

    public string HostName { get; init; } = "";

    public int Port { get; init; }

    public string CertificateThumbprint { get; init; } = "";

    public string StoreName { get; init; } = "";

    public string ApplicationId { get; init; } = "";

    public bool UsesCentralStore =>
        Kind is HttpSysMappingKind.CentralCertificateStore or HttpSysMappingKind.ScopedCentralCertificateStore;

    public string EndpointType => Kind switch
    {
        HttpSysMappingKind.IpPort => "IP:port",
        HttpSysMappingKind.HostnamePort => "Hostname:port (SNI)",
        HttpSysMappingKind.CentralCertificateStore => "Central certificate store (port)",
        _ => "Scoped central certificate store (hostname:port)"
    };

    public string ServedCertificate => !string.IsNullOrWhiteSpace(CertificateThumbprint)
        ? CertificateThumbprint
        : UsesCentralStore ? "(central store, resolved at handshake)" : "(none recorded)";

    public static string IpKey(string ip, int port) => $"{NormalizeIp(ip)}:{port}";

    public static string HostKey(string host, int port) =>
        $"{host.Trim().TrimEnd('.').ToLowerInvariant()}:{port}";

    public static string CcsKey(int port) => $"ccs:{port}";

    /// <summary>Maps IIS and HTTP.sys wildcard forms onto one comparable value.</summary>
    public static string NormalizeIp(string ip)
    {
        var value = ip.Trim();
        if (value.Length == 0 || value is "*" or "+" or "0.0.0.0")
            return "0.0.0.0";
        if (value == "::")
            return "[::]";
        return value;
    }
}
