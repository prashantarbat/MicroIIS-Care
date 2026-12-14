namespace MicronIISSSLManager.Models;

/// <summary>
/// An IIS binding with the <c>http</c> protocol. Read only so the HTTPS coverage audit can name
/// websites and endpoints that never use TLS.
/// </summary>
public sealed class PlainHttpBinding
{
    public string SiteName { get; init; } = "";

    public long SiteId { get; init; }

    public string BindingInformation { get; init; } = "";

    public string IpAddress { get; init; } = "";

    public int Port { get; init; }

    public string HostName { get; init; } = "";

    /// <summary>Site root folder from IIS; used to locate web.config for an HSTS or redirect change.</summary>
    public string PhysicalPath { get; init; } = "";

    /// <summary>Endpoint as a browser would write it, for example <c>http://portal.example.com:80</c>.</summary>
    public string Endpoint
    {
        get
        {
            var host = !string.IsNullOrWhiteSpace(HostName) ? HostName
                : !string.IsNullOrWhiteSpace(IpAddress) ? IpAddress
                : "*";
            return $"http://{host}:{Port}";
        }
    }

    /// <summary>True for a loopback host or address, where plain HTTP is usually local development noise.</summary>
    public bool IsLoopback
    {
        get
        {
            foreach (var value in new[] { HostName, IpAddress })
            {
                if (string.IsNullOrWhiteSpace(value))
                    continue;
                var host = value.Trim('[', ']');
                if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase) ||
                    host == "::1" ||
                    host.StartsWith("127.", StringComparison.Ordinal))
                    return true;
            }
            return false;
        }
    }
}
