using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

/// <summary>
/// Performs a real TLS handshake against a discovered binding, sending the binding's host
/// name as SNI, and reports the certificate the server actually presents. This is the only
/// check that proves what a client receives, as opposed to what IIS or HTTP.sys is configured
/// to do.
/// </summary>
public sealed class TlsProbeService
{
    private static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(6);
    private static readonly TimeSpan HandshakeTimeout = TimeSpan.FromSeconds(8);

    public async Task<TlsProbeResult> ProbeAsync(
        BindingRecord binding,
        CancellationToken cancellationToken = default)
    {
        var hostName = binding.HostName.Trim();
        var port = binding.Port;
        // Label the probe by what was verified: the host name for SNI bindings, otherwise
        // the IP endpoint that HTTP.sys serves for every host name on it.
        var target = $"{(hostName.Length > 0 ? hostName : HttpSysSslMapping.NormalizeIp(binding.IpAddress))}:{port}";

        IPAddress? reportedAddress = null;
        Exception? reportedError = null;

        foreach (var address in GetEndpointCandidates(binding))
        {
            try
            {
                return await ProbeEndpointAsync(binding, hostName, port, address, target, cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                return Failure(target, hostName, port, "Probe cancelled.");
            }
            catch (Exception ex) when (ex is SocketException or IOException
                                           or AuthenticationException or OperationCanceledException
                                           or TimeoutException)
            {
                // Keep the first real failure: a handshake error on the binding's own address
                // is more useful than a later connection refusal on a fallback candidate.
                if (reportedError is null || (IsConnectionRefused(reportedError) && !IsConnectionRefused(ex)))
                {
                    reportedError = ex;
                    reportedAddress = address;
                }
            }
        }

        var addressText = reportedAddress is null ? "" : $"{reportedAddress}:{port} ";
        return Failure(target, hostName, port, $"{addressText}{DescribeError(reportedError)}".Trim());
    }

    private static async Task<TlsProbeResult> ProbeEndpointAsync(
        BindingRecord binding,
        string hostName,
        int port,
        IPAddress address,
        string target,
        CancellationToken cancellationToken)
    {
        using var tcp = new TcpClient(address.AddressFamily);

        using (var connectCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
        {
            connectCts.CancelAfter(ConnectTimeout);
            await tcp.ConnectAsync(address, port, connectCts.Token);
        }

        X509Certificate2? ownedServed = null;

        using var ssl = new SslStream(
            tcp.GetStream(),
            leaveInnerStreamOpen: false,
            // Accept whatever is presented so an expired, self-signed, or wrong certificate
            // is reported instead of aborting the probe.
            userCertificateValidationCallback: (_, certificate, _, _) =>
            {
                if (ownedServed is null && certificate is not null)
                    ownedServed = X509CertificateLoader.LoadCertificate(certificate.GetRawCertData());
                return true;
            });

        var options = new SslClientAuthenticationOptions
        {
            // The binding's host name is the SNI value. Without one, TLS is negotiated
            // against the endpoint, which is what an IP-based binding serves.
            TargetHost = hostName.Length > 0 ? hostName : address.ToString(),
            CertificateRevocationCheckMode = X509RevocationMode.NoCheck,
            EnabledSslProtocols = SslProtocols.None,
            ApplicationProtocols = new List<SslApplicationProtocol> { SslApplicationProtocol.Http11 }
        };

        using (var handshakeCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
        {
            handshakeCts.CancelAfter(HandshakeTimeout);
            await ssl.AuthenticateAsClientAsync(options, handshakeCts.Token);
        }

        if (ownedServed is null && ssl.RemoteCertificate is { } remoteCert)
            ownedServed = X509CertificateLoader.LoadCertificate(remoteCert.GetRawCertData());

        using var served = ownedServed;

        if (served is null)
            throw new AuthenticationException("The server completed the handshake without presenting a certificate.");

        var chainStatus = CertificateService.GetOfflineChainStatus(served);
        var expires = DescribeExpiry(served);

        var hostMatch = hostName.Length == 0
            ? "No SNI (binding has no host name)"
            : CertificateService.CoversHost(served, hostName)
                ? "Match"
                : $"MISMATCH (cert covers: {DescribeCoveredNames(served)})";

        var status = DescribeStatus(served, hostName, chainStatus);

        if (binding.CertificateThumbprint.Length > 0 &&
            IisService.Normalize(binding.CertificateThumbprint) != IisService.Normalize(served.Thumbprint))
        {
            status += ", served certificate differs from the certificate the binding records";
        }

        return new TlsProbeResult
        {
            Target = target,
            HostName = hostName,
            Port = port,
            Address = address.ToString(),
            ServedSubject = served.GetNameInfo(X509NameType.SimpleName, false),
            ServedThumbprint = served.Thumbprint,
            ServedIssuer = served.Issuer,
            Expiry = expires,
            HostNameMatch = hostMatch,
            ChainStatus = chainStatus,
            TlsVersion = ssl.SslProtocol.ToString(),
            Status = status
        };
    }

    /// <summary>
    /// The certificate is installed on this machine, so the local endpoint is probed: the
    /// binding's own address when it names a non-wildcard IP, otherwise loopback (HTTP.sys wildcard
    /// bindings accept it).
    /// </summary>
    public static IReadOnlyList<IPAddress> GetEndpointCandidates(BindingRecord binding)
    {
        var candidates = new List<IPAddress>(3);
        var configured = binding.IpAddress.Trim().Trim('[', ']');
        if (configured.Length > 0 &&
            configured is not ("*" or "+") &&
            IPAddress.TryParse(configured, out var address) &&
            !address.Equals(IPAddress.Any) &&
            !address.Equals(IPAddress.IPv6Any))
        {
            candidates.Add(address);
        }

        if (!candidates.Contains(IPAddress.Loopback))
            candidates.Add(IPAddress.Loopback);

        if (Socket.OSSupportsIPv6 && !candidates.Contains(IPAddress.IPv6Loopback))
            candidates.Add(IPAddress.IPv6Loopback);

        return candidates;
    }

    private static string DescribeStatus(X509Certificate2 served, string hostName, string chainStatus)
    {
        if (served.NotAfter < DateTime.Now)
            return "Expired";

        if (served.NotBefore > DateTime.Now)
            return "Not yet valid";

        if (hostName.Length > 0 && !CertificateService.CoversHost(served, hostName))
            return "Host name mismatch";

        if (!chainStatus.StartsWith("Valid", StringComparison.Ordinal))
            return "Chain problem";

        return "Verified";
    }

    private static string DescribeExpiry(X509Certificate2 certificate)
    {
        var days = (int)Math.Round((certificate.NotAfter - DateTime.Now).TotalDays);
        var date = certificate.NotAfter.ToString("yyyy-MM-dd");

        return days switch
        {
            < 0 => $"expired {Math.Abs(days)} day(s) ago ({date})",
            0 => $"expires today ({date})",
            _ => $"expires in {days} day(s) ({date})"
        };
    }

    private static string DescribeCoveredNames(X509Certificate2 certificate)
    {
        var names = CertificateService.GetDnsNames(certificate).ToList();

        if (names.Count == 0 && certificate.GetNameInfo(X509NameType.DnsName, false) is { Length: > 0 } commonName)
            names.Add(commonName);

        return names.Count == 0 ? "no DNS names" : string.Join(", ", names);
    }

    private static bool IsConnectionRefused(Exception error) =>
        error is SocketException { SocketErrorCode: SocketError.ConnectionRefused };

    private static string DescribeError(Exception? error) => error switch
    {
        null => "no endpoint could be reached.",
        SocketException { SocketErrorCode: SocketError.ConnectionRefused } =>
            "connection refused (nothing is listening on that port).",
        SocketException socket => $"socket error {socket.SocketErrorCode}.",
        AuthenticationException auth => $"TLS handshake failed: {auth.Message}",
        OperationCanceledException => "timed out during connect or TLS handshake.",
        _ => error.Message
    };

    private static TlsProbeResult Failure(string target, string hostName, int port, string error) =>
        new()
        {
            Target = target,
            HostName = hostName,
            Port = port,
            Error = error
        };

    /// <summary>
    /// Actively tests whether this binding accepts deprecated protocols (TLS 1.0 / 1.1) or
    /// modern protocols (TLS 1.2 / 1.3) and inspects the negotiated cipher suite for weak ciphers.
    /// </summary>
    public async Task<TlsAuditResult> AuditProtocolsAndCiphersAsync(
        BindingRecord binding,
        CancellationToken cancellationToken = default)
    {
        var hostName = binding.HostName.Trim();
        var port = binding.Port;
        var target = $"{(hostName.Length > 0 ? hostName : HttpSysSslMapping.NormalizeIp(binding.IpAddress))}:{port}";

#pragma warning disable SYSLIB0039 // Intentional audit probe of deprecated TLS 1.0 and TLS 1.1
        var targets = new (string Name, SslProtocols Flag, bool Deprecated)[]
        {
            ("TLS 1.0", SslProtocols.Tls, true),
            ("TLS 1.1", SslProtocols.Tls11, true),
            ("TLS 1.2", SslProtocols.Tls12, false),
            ("TLS 1.3", SslProtocols.Tls13, false)
        };
#pragma warning restore SYSLIB0039

        var checks = new List<TlsProtocolCheck>(targets.Length);
        var candidates = GetEndpointCandidates(binding);
        var address = await ResolveReachableEndpointAsync(candidates, port, cancellationToken) ?? candidates[0];

        foreach (var item in targets)
        {
            checks.Add(await ProbeSingleProtocolAsync(address, port, hostName, item.Name, item.Flag, item.Deprecated, cancellationToken));
        }

        var anyAccepted = checks.Any(c => c.Accepted);
        var hasDeprecated = checks.Any(c => c.Deprecated && c.Accepted);
        var hasWeakCipher = checks.Any(c => c.Accepted && IsWeakCipherSuite(c.CipherAlgorithm));

        var acceptedList = checks.Where(c => c.Accepted).Select(c => c.ProtocolName).ToList();
        var summary = !anyAccepted
            ? $"No TLS versions succeeded against {address}:{port}."
            : hasDeprecated || hasWeakCipher
                ? $"NON-COMPLIANT ({string.Join(", ", acceptedList)}): " +
                  string.Join("; ", new[]
                  {
                      hasDeprecated ? "Deprecated TLS 1.0/1.1 accepted" : "",
                      hasWeakCipher ? "Weak cipher negotiated" : ""
                  }.Where(s => s.Length > 0))
                : $"Compliant ({string.Join(", ", acceptedList)})";

        return new TlsAuditResult(target, hostName, port, anyAccepted, hasDeprecated, hasWeakCipher, summary, checks);
    }

    private static async Task<IPAddress?> ResolveReachableEndpointAsync(
        IReadOnlyList<IPAddress> candidates,
        int port,
        CancellationToken cancellationToken)
    {
        foreach (var candidate in candidates)
        {
            try
            {
                using var tcp = new TcpClient(candidate.AddressFamily);
                using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                cts.CancelAfter(ConnectTimeout);
                await tcp.ConnectAsync(candidate, port, cts.Token);
                return candidate;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch
            {
                // Try the next candidate endpoint.
            }
        }
        return null;
    }

    private static async Task<TlsProtocolCheck> ProbeSingleProtocolAsync(
        IPAddress address,
        int port,
        string hostName,
        string protocolName,
        SslProtocols protocolFlag,
        bool deprecated,
        CancellationToken cancellationToken)
    {
        try
        {
            using var tcp = new TcpClient(address.AddressFamily);
            using (var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                cts.CancelAfter(ConnectTimeout);
                await tcp.ConnectAsync(address, port, cts.Token);
            }

            using var ssl = new SslStream(tcp.GetStream(), false, (_, _, _, _) => true);
            var options = new SslClientAuthenticationOptions
            {
                TargetHost = hostName.Length > 0 ? hostName : address.ToString(),
                EnabledSslProtocols = protocolFlag,
                CertificateRevocationCheckMode = X509RevocationMode.NoCheck
            };
            using (var hsCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                hsCts.CancelAfter(HandshakeTimeout);
                await ssl.AuthenticateAsClientAsync(options, hsCts.Token);
            }

            var suite = ssl.NegotiatedCipherSuite.ToString();
            var weak = IsWeakCipherSuite(suite);
            var note = deprecated
                ? "WARNING: Deprecated protocol accepted by server; disable via Schannel registry/policy."
                : weak
                    ? $"WARNING: Weak cipher suite negotiated ({suite})."
                    : "OK";

            return new TlsProtocolCheck(protocolName, deprecated, true, suite, weak ? 56 : 128, "", "", note);
        }
        catch (Exception ex) when (ex is SocketException or IOException or AuthenticationException or OperationCanceledException or TimeoutException)
        {
            return new TlsProtocolCheck(
                protocolName,
                deprecated,
                false,
                "",
                0,
                "",
                "",
                deprecated ? "Disabled (good)" : $"Rejected ({ex.Message})");
        }
    }

    public static bool IsWeakCipherSuite(string suiteName)
    {
        if (string.IsNullOrWhiteSpace(suiteName)) return false;
        return suiteName.Contains("_RC4_", StringComparison.OrdinalIgnoreCase) ||
               suiteName.Contains("_DES_", StringComparison.OrdinalIgnoreCase) ||
               suiteName.Contains("_3DES_", StringComparison.OrdinalIgnoreCase) ||
               suiteName.Contains("_NULL_", StringComparison.OrdinalIgnoreCase) ||
               suiteName.Contains("_EXPORT_", StringComparison.OrdinalIgnoreCase) ||
               suiteName.Contains("_MD5", StringComparison.OrdinalIgnoreCase);
    }
}
