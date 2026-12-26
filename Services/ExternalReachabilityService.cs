using System.Net;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

public sealed record ExternalReachabilityReport(
    string HostName,
    int Port,
    string DnsStatus,
    string FirewallStatus,
    string ExternalTlsStatus,
    bool AllChecksHealthy,
    IReadOnlyList<string> Details,
    string CaaStatus = "",
    string OcspStaplingStatus = "");

/// <summary>
/// Checks what outside visitors actually experience: DNS name resolution vs local IPs, Windows
/// Firewall profile state via COM (<c>HNetCfg.FwPolicy2</c>), and a real TLS handshake against
/// the DNS-resolved external IP address—without PowerShell.
/// </summary>
public sealed class ExternalReachabilityService
{
    public async Task<ExternalReachabilityReport> CheckAsync(
        BindingRecord binding,
        CancellationToken cancellationToken = default)
    {
        var host = string.IsNullOrWhiteSpace(binding.HostName) ? "localhost" : binding.HostName.Trim();
        var port = binding.Port > 0 ? binding.Port : 443;
        var details = new List<string>();

        // 1. DNS check
        IPAddress[] resolved;
        string dnsStatus;
        var dnsOk = false;
        try
        {
            resolved = await Dns.GetHostAddressesAsync(host, cancellationToken).ConfigureAwait(false);
            if (resolved.Length == 0)
            {
                dnsStatus = "DNS returned no IP addresses.";
            }
            else
            {
                dnsOk = true;
                var localIps = GetLocalIpAddresses();
                var matchesLocal = resolved.Any(r => IPAddress.IsLoopback(r) || localIps.Contains(r));
                dnsStatus = matchesLocal
                    ? $"OK — '{host}' points to this server ({string.Join(", ", resolved.Select(a => a.ToString()))})."
                    : $"Heads up — '{host}' resolves to {string.Join(", ", resolved.Select(a => a.ToString()))}, which is not a local IP on this computer (may be behind a load balancer or proxy).";
                details.Add($"DNS: {dnsStatus}");
            }
        }
        catch (Exception ex) when (ex is SocketException or ArgumentException)
        {
            resolved = Array.Empty<IPAddress>();
            dnsStatus = $"DNS lookup failed for '{host}': {ex.Message}";
            details.Add($"DNS: {dnsStatus}");
        }

        // 2. Windows Firewall COM check
        var firewallStatus = InspectWindowsFirewall(port);
        details.Add($"Firewall: {firewallStatus}");

        // 3. External/DNS TLS handshake check
        var tlsStatus = "Skipped (DNS did not resolve).";
        var tlsOk = false;
        if (resolved.Length > 0)
        {
            var probe = await ProbeResolvedEndpointAsync(host, port, resolved[0], binding.CertificateThumbprint, cancellationToken).ConfigureAwait(false);
            tlsOk = probe.Ok;
            tlsStatus = probe.Status;
            details.Add($"External TLS: {tlsStatus}");
        }

        // 4. DNS CAA + OCSP Stapling status
        var caa = await new DnsCaaLookupService().CheckAsync(host, cancellationToken: cancellationToken).ConfigureAwait(false);
        details.Add($"DNS CAA: {caa.Summary}");

        var ocsp = string.IsNullOrWhiteSpace(binding.OcspStaplingStatus)
            ? "Check 'My websites' -> OCSP stapling column"
            : binding.OcspStaplingStatus;
        details.Add($"OCSP Stapling: {ocsp}");

        return new ExternalReachabilityReport(
            host,
            port,
            dnsStatus,
            firewallStatus,
            tlsStatus,
            dnsOk && tlsOk && caa.AllowsIssuer,
            details,
            caa.Summary,
            ocsp);
    }

    internal static HashSet<IPAddress> GetLocalIpAddresses()
    {
        var set = new HashSet<IPAddress>();
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up)
                    continue;
                foreach (var uni in nic.GetIPProperties().UnicastAddresses)
                    set.Add(uni.Address);
            }
        }
        catch
        {
            // Ignore interface enumeration failures on restricted systems.
        }
        return set;
    }

    internal static string InspectWindowsFirewall(int port)
    {
        try
        {
            var type = Type.GetTypeFromProgID("HNetCfg.FwPolicy2");
            if (type is null)
                return "Windows Firewall COM policy is unavailable.";

            var policy = Activator.CreateInstance(type);
            if (policy is null)
                return "Could not open Windows Firewall policy.";

            var profileMask = Convert.ToInt32(type.InvokeMember("CurrentProfileTypes", BindingFlags.GetProperty, null, policy, null));
            var enabled = Convert.ToBoolean(type.InvokeMember("FirewallEnabled", BindingFlags.GetProperty, null, policy, [profileMask]));
            if (!enabled)
                return $"Firewall is currently OFF on active profile ({port} reachable unless blocked externally).";

            var rulesObj = type.InvokeMember("Rules", BindingFlags.GetProperty, null, policy, null);
            if (rulesObj is not null)
            {
                var allowFound = false;
                foreach (var rule in (System.Collections.IEnumerable)rulesObj)
                {
                    if (rule is null) continue;
                    var rType = rule.GetType();
                    var isEnabled = Convert.ToBoolean(rType.InvokeMember("Enabled", BindingFlags.GetProperty, null, rule, null));
                    if (!isEnabled) continue;
                    var dir = Convert.ToInt32(rType.InvokeMember("Direction", BindingFlags.GetProperty, null, rule, null));
                    var action = Convert.ToInt32(rType.InvokeMember("Action", BindingFlags.GetProperty, null, rule, null));
                    var protocol = Convert.ToInt32(rType.InvokeMember("Protocol", BindingFlags.GetProperty, null, rule, null));
                    if (dir != 1 || action != 1 || (protocol != 6 && protocol != 256)) continue; // 1=In, 1=Allow, 6=TCP, 256=Any

                    var localPorts = Convert.ToString(rType.InvokeMember("LocalPorts", BindingFlags.GetProperty, null, rule, null)) ?? "";
                    if (PortListMatches(localPorts, port))
                    {
                        allowFound = true;
                        break;
                    }
                }

                return allowFound
                    ? $"OK — Windows Firewall allows inbound TCP port {port}."
                    : $"Warning — No enabled inbound Allow rule found for TCP port {port} on active Windows Firewall.";
            }

            return $"Windows Firewall is enabled (port {port} rule count could not be enumerated).";
        }
        catch (Exception ex) when (ex is TargetInvocationException or COMException or InvalidOperationException or UnauthorizedAccessException)
        {
            return $"Could not inspect Windows Firewall: {(ex.InnerException ?? ex).Message}";
        }
    }

    internal static bool PortListMatches(string localPorts, int port)
    {
        if (string.IsNullOrWhiteSpace(localPorts) || localPorts.Trim() == "*")
            return true;

        var target = port.ToString(System.Globalization.CultureInfo.InvariantCulture);
        foreach (var token in localPorts.Split([',', ';'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (token.Equals(target, StringComparison.OrdinalIgnoreCase))
                return true;

            var dash = token.IndexOf('-');
            if (dash > 0 &&
                int.TryParse(token[..dash], out var start) &&
                int.TryParse(token[(dash + 1)..], out var end) &&
                port >= start && port <= end)
            {
                return true;
            }
        }
        return false;
    }

    private static async Task<(bool Ok, string Status)> ProbeResolvedEndpointAsync(
        string host,
        int port,
        IPAddress ip,
        string expectedThumbprint,
        CancellationToken ct)
    {
        try
        {
            using var tcp = new TcpClient(ip.AddressFamily);
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(TimeSpan.FromSeconds(7));
            await tcp.ConnectAsync(ip, port, timeoutCts.Token).ConfigureAwait(false);

            X509Certificate2? served = null;
            using var ssl = new SslStream(tcp.GetStream(), false, (_, cert, _, _) =>
            {
                if (served is null && cert is not null)
                    served = X509CertificateLoader.LoadCertificate(cert.GetRawCertData());
                return true;
            });

            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = host,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck
            }, timeoutCts.Token).ConfigureAwait(false);

            using (served)
            {
                if (served is null)
                    return (false, $"Connected to {ip}:{port}, but no certificate was presented.");

                var servedThumb = IisService.Normalize(served.Thumbprint);
                var expected = IisService.Normalize(expectedThumbprint);
                var hostOk = CertificateService.CoversHost(served, host);
                var matchNote = expected.Length > 0 && !string.Equals(servedThumb, expected, StringComparison.OrdinalIgnoreCase)
                    ? $" Warning: external endpoint served thumbprint {servedThumb} instead of IIS thumbprint {expected}."
                    : " Matches IIS certificate.";

                return hostOk
                    ? (true, $"OK — {ip}:{port} answered with {ssl.SslProtocol} and a matching certificate for '{host}'.{matchNote}")
                    : (false, $"Certificate host mismatch at {ip}:{port} — certificate is for '{served.Subject}', not '{host}'.");
            }
        }
        catch (Exception ex)
        {
            return (false, $"Could not reach {ip}:{port} externally: {ex.Message}");
        }
    }
}
