using System.Buffers.Binary;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;

namespace MicronIISSSLManager.Services;

public sealed record CaaRecordItem(byte Flags, string Tag, string Value);

public sealed record CaaCheckResult(
    bool Checked,
    bool AllowsIssuer,
    string MatchedDomain,
    IReadOnlyList<CaaRecordItem> Records,
    string Summary);

internal interface IDnsWireTransport
{
    Task<byte[]?> QueryUdpAsync(IPAddress dnsServer, byte[] requestPacket, CancellationToken cancellationToken);
}

/// <summary>
/// Pure C# RFC 1035 / RFC 8659 DNS CAA (QTYPE 257) query engine with zero PowerShell or external
/// libraries. Inspects DNS Certification Authority Authorization records up the domain tree
/// before Let's Encrypt / ACME production issuance so CAA blocks are caught before hitting rate limits.
/// </summary>
public sealed class DnsCaaLookupService
{
    private const ushort QTypeCaa = 257;
    private const ushort QClassIn = 1;

    private readonly IDnsWireTransport _transport;
    private readonly IReadOnlyList<IPAddress>? _overrideDnsServers;

    public DnsCaaLookupService()
        : this(new UdpDnsWireTransport(), null)
    {
    }

    internal DnsCaaLookupService(IDnsWireTransport transport, IReadOnlyList<IPAddress>? dnsServers = null)
    {
        _transport = transport;
        _overrideDnsServers = dnsServers;
    }

    public async Task<CaaCheckResult> CheckAsync(
        string domain,
        string issuerDomain = "letsencrypt.org",
        CancellationToken cancellationToken = default)
    {
        var clean = (domain ?? "").Trim().TrimEnd('.');
        if (clean.StartsWith("*.", StringComparison.Ordinal))
            clean = clean[2..];

        if (clean.Length == 0 || clean.Equals("localhost", StringComparison.OrdinalIgnoreCase) || IPAddress.TryParse(clean, out _))
            return new CaaCheckResult(false, true, clean, Array.Empty<CaaRecordItem>(), "Skipped (localhost/IP — CAA applies only to public DNS names).");

        var resolvers = _overrideDnsServers ?? DiscoverResolvers();
        if (resolvers.Count == 0)
            return new CaaCheckResult(false, true, clean, Array.Empty<CaaRecordItem>(), "No DNS resolver reachable to query CAA.");

        var labels = clean.Split('.', StringSplitOptions.RemoveEmptyEntries);
        for (var start = 0; start <= Math.Max(0, labels.Length - 2); start++)
        {
            var probeDomain = string.Join(".", labels.Skip(start));
            var txId = (ushort)Random.Shared.Next(1, 65534);
            var query = BuildCaaQueryPacket(txId, probeDomain);

            foreach (var server in resolvers.Take(2))
            {
                var response = await _transport.QueryUdpAsync(server, query, cancellationToken).ConfigureAwait(false);
                if (response is null || response.Length < 12)
                    continue;

                if (TryParseCaaResponse(response, txId, out var records) && records.Count > 0)
                {
                    var allowed = EvaluateAuthorization(records, issuerDomain, clean.StartsWith("*.", StringComparison.Ordinal) || domain!.Trim().StartsWith("*.", StringComparison.Ordinal));
                    var listText = string.Join("; ", records.Select(r => $"{r.Flags} {r.Tag} \"{r.Value}\""));
                    var summary = allowed
                        ? $"OK — CAA on '{probeDomain}' permits '{issuerDomain}' ({listText})."
                        : $"BLOCKED BY CAA — '{probeDomain}' restricts issuance ({listText}) and does not authorize '{issuerDomain}'.";
                    return new CaaCheckResult(true, allowed, probeDomain, records, summary);
                }
            }
        }

        return new CaaCheckResult(true, true, clean, Array.Empty<CaaRecordItem>(),
            $"OK — No CAA restriction records found on '{clean}' or parent domain (all public CAs permitted).");
    }

    internal static bool EvaluateAuthorization(IReadOnlyList<CaaRecordItem> records, string issuerDomain, bool isWildcard)
    {
        var issueWildTags = records.Where(r => r.Tag.Equals("issuewild", StringComparison.OrdinalIgnoreCase)).ToList();
        var issueTags = records.Where(r => r.Tag.Equals("issue", StringComparison.OrdinalIgnoreCase)).ToList();

        var relevant = isWildcard && issueWildTags.Count > 0 ? issueWildTags : issueTags;
        if (relevant.Count == 0)
            return true;

        foreach (var rec in relevant)
        {
            var val = rec.Value.Split(';', 2)[0].Trim();
            if (string.Equals(val, issuerDomain.Trim(), StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    internal static byte[] BuildCaaQueryPacket(ushort txId, string domainName)
    {
        using var ms = new MemoryStream(128);
        Span<byte> hdr = stackalloc byte[12];
        BinaryPrimitives.WriteUInt16BigEndian(hdr[0..2], txId);
        BinaryPrimitives.WriteUInt16BigEndian(hdr[2..4], 0x0100); // Standard recursive query
        BinaryPrimitives.WriteUInt16BigEndian(hdr[4..6], 1);      // QDCOUNT = 1
        ms.Write(hdr);

        foreach (var label in domainName.TrimEnd('.').Split('.', StringSplitOptions.RemoveEmptyEntries))
        {
            var bytes = Encoding.ASCII.GetBytes(label);
            if (bytes.Length > 63) throw new ArgumentException("DNS label exceeds 63 bytes.", nameof(domainName));
            ms.WriteByte((byte)bytes.Length);
            ms.Write(bytes);
        }
        ms.WriteByte(0); // root label

        Span<byte> qTail = stackalloc byte[4];
        BinaryPrimitives.WriteUInt16BigEndian(qTail[0..2], QTypeCaa);
        BinaryPrimitives.WriteUInt16BigEndian(qTail[2..4], QClassIn);
        ms.Write(qTail);

        return ms.ToArray();
    }

    internal static bool TryParseCaaResponse(byte[] packet, ushort expectedTxId, out List<CaaRecordItem> records)
    {
        records = [];
        if (packet.Length < 12) return false;
        var txId = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(0, 2));
        if (txId != expectedTxId) return false;

        var qdCount = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(4, 2));
        var anCount = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(6, 2));

        var offset = 12;
        for (var q = 0; q < qdCount; q++)
        {
            if (!SkipName(packet, ref offset) || offset + 4 > packet.Length)
                return false;
            offset += 4;
        }

        for (var a = 0; a < anCount; a++)
        {
            if (!SkipName(packet, ref offset) || offset + 10 > packet.Length)
                return false;

            var rType = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(offset, 2));
            var rLen = BinaryPrimitives.ReadUInt16BigEndian(packet.AsSpan(offset + 8, 2));
            offset += 10;

            if (offset + rLen > packet.Length)
                return false;

            if (rType == QTypeCaa && rLen >= 2)
            {
                var flags = packet[offset];
                var tagLen = packet[offset + 1];
                if (2 + tagLen <= rLen)
                {
                    var tag = Encoding.ASCII.GetString(packet, offset + 2, tagLen);
                    var value = Encoding.ASCII.GetString(packet, offset + 2 + tagLen, rLen - 2 - tagLen);
                    records.Add(new CaaRecordItem(flags, tag, value));
                }
            }
            offset += rLen;
        }

        return true;
    }

    private static bool SkipName(byte[] packet, ref int offset)
    {
        var steps = 0;
        while (offset < packet.Length && steps++ < 128)
        {
            var len = packet[offset];
            if (len == 0)
            {
                offset++;
                return true;
            }
            if ((len & 0xC0) == 0xC0)
            {
                if (offset + 1 >= packet.Length) return false;
                offset += 2;
                return true;
            }
            offset += 1 + len;
        }
        return false;
    }

    private static IReadOnlyList<IPAddress> DiscoverResolvers()
    {
        var list = new List<IPAddress>();
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up ||
                    nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                    continue;
                foreach (var dns in nic.GetIPProperties().DnsAddresses)
                {
                    if (dns.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(dns) && !list.Contains(dns))
                        list.Add(dns);
                }
            }
        }
        catch
        {
            // Fallback below.
        }

        if (list.Count == 0)
            list.Add(IPAddress.Parse("1.1.1.1"));

        return list;
    }

    private sealed class UdpDnsWireTransport : IDnsWireTransport
    {
        public async Task<byte[]?> QueryUdpAsync(IPAddress dnsServer, byte[] requestPacket, CancellationToken cancellationToken)
        {
            try
            {
                using var udp = new UdpClient(dnsServer.AddressFamily);
                udp.Connect(dnsServer, 53);
                await udp.SendAsync(requestPacket, cancellationToken).ConfigureAwait(false);

                using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                cts.CancelAfter(TimeSpan.FromSeconds(2));
                var recv = await udp.ReceiveAsync(cts.Token).ConfigureAwait(false);
                return recv.Buffer;
            }
            catch
            {
                return null;
            }
        }
    }
}
