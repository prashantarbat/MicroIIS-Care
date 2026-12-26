using System.Globalization;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using System.Xml;
using System.Xml.Linq;
using MicronIISSSLManager.Models;
using Microsoft.Win32;

namespace MicronIISSSLManager.Services;

/// <summary>
/// Audits IIS HTTPS bindings and CCS availability across local and remote Windows servers using
/// C# and native Windows APIs only (local IIS APIs locally, and SMB <c>ADMIN$</c> + Remote Registry +
/// CryptoAPI remotely; no PowerShell or external shell processes) and flags cross-node drift.
/// </summary>
public sealed partial class FarmInventoryService
{
    private const uint CertStoreProvSystem = 10;
    private const uint CertSystemStoreLocalMachine = 0x00020000;
    private const uint CertStoreReadOnlyFlag = 0x00008000;

    [GeneratedRegex(@"^[A-Za-z0-9.\-:]+$")]
    private static partial Regex SafeHostRegex();

    internal sealed record HttpSysBindingEntry(string Thumbprint, string StoreName);

    internal sealed record RemoteCertLookupResult(bool StoreOpened, string Error, DateTime? NotAfter);

    public static IReadOnlyList<string> ParseServerList(string raw) =>
        (raw ?? "")
            .Split([',', ';', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

    public async Task<(IReadOnlyList<FarmBindingRow> Rows, IReadOnlyList<string> Errors)> AuditServersAsync(
        IReadOnlyList<string> servers,
        int renewalWindowDays = 30,
        CancellationToken cancellationToken = default)
    {
        var list = servers
            .Select(s => s.Trim())
            .Where(s => s.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (list.Count == 0)
            list.Add(Environment.MachineName);

        var rows = new List<FarmBindingRow>();
        var errors = new List<string>();

        var tasks = list.Select(server => QuerySingleServerAsync(server, renewalWindowDays, cancellationToken));
        var results = await Task.WhenAll(tasks);

        foreach (var (serverRows, error) in results)
        {
            rows.AddRange(serverRows);
            if (!string.IsNullOrWhiteSpace(error))
                errors.Add(error);
        }

        ComputeFarmConsistency(rows, list.Count);
        return (rows.OrderBy(r => r.SiteName, StringComparer.OrdinalIgnoreCase)
                    .ThenBy(r => r.HostName, StringComparer.OrdinalIgnoreCase)
                    .ThenBy(r => r.ServerName, StringComparer.OrdinalIgnoreCase)
                    .ToList(), errors);
    }

    public static void ComputeFarmConsistency(IReadOnlyList<FarmBindingRow> rows, int auditedServerCount)
    {
        var realRows = rows.Where(r => !r.CertificateStatus.StartsWith("Query failed", StringComparison.OrdinalIgnoreCase)).ToList();
        var groups = realRows.GroupBy(r =>
            !string.IsNullOrWhiteSpace(r.HostName)
                ? $"HOST:{r.HostName.Trim().ToLowerInvariant()}|{ExtractPort(r.BindingInformation)}"
                : $"BIND:{r.SiteName}|{r.BindingInformation}",
            StringComparer.OrdinalIgnoreCase);

        foreach (var group in groups)
        {
            var members = group.ToList();
            var distinctServers = members.Select(m => m.ServerName).Distinct(StringComparer.OrdinalIgnoreCase).Count();
            var signatures = members
                .Select(m => $"{m.SslMode}|{IisService.Normalize(m.CertificateThumbprint)}")
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Count();

            string status;
            if (signatures > 1)
                status = $"DRIFT: {signatures} different thumbprint/mode configurations across farm";
            else if (auditedServerCount > 1 && distinctServers < auditedServerCount)
                status = $"Present on {distinctServers}/{auditedServerCount} server(s)";
            else
                status = auditedServerCount > 1 ? $"Consistent ({distinctServers} servers)" : "Single server";

            foreach (var m in members)
                m.Consistency = status;
        }

        foreach (var row in rows.Where(r => r.Consistency.Length == 0))
            row.Consistency = row.CertificateStatus.StartsWith("Query failed", StringComparison.OrdinalIgnoreCase)
                ? "Server error"
                : "Single server";
    }

    private async Task<(IReadOnlyList<FarmBindingRow> Rows, string Error)> QuerySingleServerAsync(
        string server,
        int windowDays,
        CancellationToken cancellationToken)
    {
        if (IsLocalServer(server))
            return await Task.Run(() => QueryLocal(server, windowDays), cancellationToken);

        if (!IsValidHostTarget(server))
        {
            var err = $"Rejected invalid server name '{server}'.";
            return ([ErrorRow(server, err)], err);
        }

        return await QueryRemoteAsync(server, windowDays, cancellationToken);
    }

    internal static bool IsValidHostTarget(string server) =>
        !string.IsNullOrWhiteSpace(server) &&
        SafeHostRegex().IsMatch(server) &&
        Uri.CheckHostName(server) != UriHostNameType.Unknown;

    internal static string ToUncHost(string server)
    {
        var trimmed = server.Trim().Trim('[', ']');
        return Uri.CheckHostName(trimmed) == UriHostNameType.IPv6
            ? trimmed.Replace(':', '-') + ".ipv6-literal.net"
            : trimmed;
    }

    private static (IReadOnlyList<FarmBindingRow> Rows, string Error) QueryLocal(string label, int windowDays)
    {
        try
        {
            var bindings = new IisService().GetHttpsBindings(windowDays);
            var ccs = new CcsService().ReadState();
            var ccsLabel = ccs.Availability.ToString();

            var list = bindings.Select(b => new FarmBindingRow
            {
                ServerName = label,
                SiteName = b.SiteName,
                BindingInformation = b.BindingInformation,
                HostName = b.HostName,
                SslMode = b.SslMode,
                CertificateThumbprint = b.CertificateThumbprint,
                CertificateExpiry = b.CertificateExpiry,
                CertificateStatus = b.CertificateStatus,
                CcsStatus = ccsLabel
            }).ToList();

            return (list, "");
        }
        catch (Exception ex)
        {
            var err = $"{label}: {ex.Message}";
            return ([ErrorRow(label, ex.Message)], err);
        }
    }

    private static async Task<(IReadOnlyList<FarmBindingRow> Rows, string Error)> QueryRemoteAsync(
        string server,
        int windowDays,
        CancellationToken cancellationToken)
    {
        var remoteRegistry = await Task.Run(() => TryReadRemoteRegistry(server), cancellationToken);

        try
        {
            var configPath = $@"\\{ToUncHost(server)}\ADMIN$\System32\inetsrv\config\applicationHost.config";
            var xml = await File.ReadAllTextAsync(configPath, cancellationToken);
            var certCache = new Dictionary<string, (bool Opened, string Error, Dictionary<string, DateTime> ExpiryByThumbprint)>(StringComparer.OrdinalIgnoreCase);

            var rows = await Task.Run(() => ParseIisSiteBindingsXml(
                server,
                xml,
                windowDays,
                DateTime.Now,
                remoteRegistry.CcsStatus,
                (ip, port, host, sslFlags) => LookupHttpSys(remoteRegistry, ip, port, host, sslFlags),
                (storeName, thumbprint) => LookupRemoteCertificate(server, storeName, thumbprint, certCache)),
                cancellationToken);

            return (rows, "");
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            var err = $"Could not read remote IIS configuration over ADMIN$ ({ex.Message})";
            return ([ErrorRow(server, err)], $"{server}: {err}");
        }
    }

    internal static IReadOnlyList<FarmBindingRow> ParseIisSiteBindingsXml(
        string server,
        string xmlContent,
        int windowDays,
        DateTime referenceNow,
        string ccsStatus,
        Func<string, int, string, int, HttpSysBindingEntry?> resolveHttpSys,
        Func<string, string, RemoteCertLookupResult> resolveCertificate)
    {
        if (string.IsNullOrWhiteSpace(xmlContent))
            return Array.Empty<FarmBindingRow>();

        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null
        };
        using var reader = XmlReader.Create(new StringReader(xmlContent), settings);
        var doc = XDocument.Load(reader);

        var rows = new List<FarmBindingRow>();
        var warnBefore = referenceNow.AddDays(windowDays);

        foreach (var site in doc.Descendants("site"))
        {
            var siteName = site.Attribute("name")?.Value
                           ?? site.Parent?.Attribute("SITE.NAME")?.Value
                           ?? "";
            if (siteName.Length == 0)
                continue;

            foreach (var binding in site.Elements("bindings").Elements("binding"))
            {
                var protocol = binding.Attribute("protocol")?.Value ?? "";
                if (!protocol.Equals("https", StringComparison.OrdinalIgnoreCase))
                    continue;

                var info = binding.Attribute("bindingInformation")?.Value ?? "";
                var (ip, port, hostName) = IisService.ParseBindingInformation(info);
                var sslFlags = int.TryParse(binding.Attribute("sslFlags")?.Value, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsedFlags)
                    ? parsedFlags
                    : 0;

                var thumbprint = IisService.Normalize(binding.Attribute("certificateHash")?.Value ?? "");
                var storeName = binding.Attribute("certificateStoreName")?.Value?.Trim() ?? "";

                if (thumbprint.Length == 0 && (sslFlags & 2) == 0)
                {
                    var httpSys = resolveHttpSys(ip, port, hostName, sslFlags);
                    if (httpSys is not null)
                    {
                        thumbprint = httpSys.Thumbprint;
                        if (storeName.Length == 0)
                            storeName = httpSys.StoreName;
                    }
                }

                if (storeName.Length == 0)
                    storeName = "My";

                var expiry = "";
                var status = (sslFlags & 2) != 0 || thumbprint.Length == 0
                    ? "Check HTTP.sys / CCS"
                    : "Missing";

                if (thumbprint.Length > 0)
                {
                    var lookup = resolveCertificate(storeName, thumbprint);
                    if (!lookup.StoreOpened)
                    {
                        status = string.IsNullOrWhiteSpace(lookup.Error)
                            ? "Thumbprint known (remote cert store unreachable)"
                            : $"Thumbprint known (remote cert store unreachable: {lookup.Error})";
                    }
                    else if (lookup.NotAfter is { } notAfter)
                    {
                        expiry = notAfter.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture);
                        status = notAfter < referenceNow
                            ? "Expired"
                            : notAfter < warnBefore
                                ? $"Expires within {windowDays} days"
                                : "Present";
                    }
                }

                rows.Add(new FarmBindingRow
                {
                    ServerName = server,
                    SiteName = siteName,
                    BindingInformation = info,
                    HostName = hostName,
                    SslMode = FormatSslMode(sslFlags),
                    CertificateThumbprint = thumbprint,
                    CertificateExpiry = expiry,
                    CertificateStatus = status,
                    CcsStatus = ccsStatus
                });
            }
        }

        return rows;
    }

    private sealed record RemoteRegistryState(
        bool RegistryReachable,
        string CcsStatus,
        Dictionary<string, HttpSysBindingEntry> SniBindings,
        Dictionary<string, HttpSysBindingEntry> IpBindings);

    private static RemoteRegistryState TryReadRemoteRegistry(string server)
    {
        var sni = new Dictionary<string, HttpSysBindingEntry>(StringComparer.OrdinalIgnoreCase);
        var ipBindings = new Dictionary<string, HttpSysBindingEntry>(StringComparer.OrdinalIgnoreCase);

        try
        {
            using var hklm = RegistryKey.OpenRemoteBaseKey(RegistryHive.LocalMachine, server, RegistryView.Registry64);

            var componentInstalled = false;
            using (var components = hklm.OpenSubKey(CcsNativeStore.ComponentsRegistryPath, writable: false))
            {
                if (components?.GetValue("CentralCertProvider") is int flag && flag != 0)
                    componentInstalled = true;
            }

            var ccsStatus = "Unavailable";
            using (var ccsKey = hklm.OpenSubKey(CcsNativeStore.CcsRegistryPath, writable: false))
            {
                if (ccsKey is not null)
                {
                    ccsStatus = CcsNativeStore.TryParseEnabledValue(ccsKey.GetValue("Enabled"), out var enabled) && enabled
                        ? "Enabled"
                        : "Disabled";
                }
                else if (componentInstalled)
                {
                    ccsStatus = "Disabled";
                }
            }

            ReadHttpSysBindingsFromRegistry(hklm, @"SYSTEM\CurrentControlSet\Services\HTTP\Parameters\SslSniBindingInfo", sni);
            ReadHttpSysBindingsFromRegistry(hklm, @"SYSTEM\CurrentControlSet\Services\HTTP\Parameters\SslBindingInfo", ipBindings);

            return new RemoteRegistryState(true, ccsStatus, sni, ipBindings);
        }
        catch (Exception)
        {
            return new RemoteRegistryState(false, "Unknown (Remote Registry unavailable)", sni, ipBindings);
        }
    }

    private static void ReadHttpSysBindingsFromRegistry(
        RegistryKey hklm,
        string subKeyPath,
        Dictionary<string, HttpSysBindingEntry> target)
    {
        using var parent = hklm.OpenSubKey(subKeyPath, writable: false);
        if (parent is null) return;

        foreach (var name in parent.GetSubKeyNames())
        {
            using var entry = parent.OpenSubKey(name, writable: false);
            if (entry?.GetValue("SslHash") is not byte[] hashBytes || hashBytes.Length == 0)
                continue;

            var thumb = Convert.ToHexString(hashBytes);
            var store = entry.GetValue("SslCertStoreName") as string;
            target[name] = new HttpSysBindingEntry(thumb, string.IsNullOrWhiteSpace(store) ? "My" : store.Trim());
        }
    }

    private static HttpSysBindingEntry? LookupHttpSys(
        RemoteRegistryState registry,
        string ip,
        int port,
        string hostName,
        int sslFlags)
    {
        if ((sslFlags & 1) != 0 && hostName.Length > 0 && port > 0)
        {
            if (registry.SniBindings.TryGetValue($"{hostName}:{port}", out var sniHit))
                return sniHit;
        }

        if (port > 0)
        {
            var normalizedIp = string.IsNullOrWhiteSpace(ip) || ip == "*" ? "0.0.0.0" : ip;
            if (registry.IpBindings.TryGetValue($"{normalizedIp}:{port}", out var exactHit))
                return exactHit;

            if (registry.IpBindings.TryGetValue($"0.0.0.0:{port}", out var wildcardV4))
                return wildcardV4;

            if (registry.IpBindings.TryGetValue($"[::]:{port}", out var wildcardV6))
                return wildcardV6;
        }

        return null;
    }

    private static RemoteCertLookupResult LookupRemoteCertificate(
        string server,
        string storeName,
        string thumbprint,
        Dictionary<string, (bool Opened, string Error, Dictionary<string, DateTime> ExpiryByThumbprint)> cache)
    {
        var key = $"{server}\\{storeName}";
        if (!cache.TryGetValue(key, out var entry))
        {
            entry = LoadRemoteStoreExpiries(server, storeName);
            cache[key] = entry;
        }

        if (!entry.Opened)
            return new RemoteCertLookupResult(false, entry.Error, null);

        return entry.ExpiryByThumbprint.TryGetValue(IisService.Normalize(thumbprint), out var expiry)
            ? new RemoteCertLookupResult(true, "", expiry)
            : new RemoteCertLookupResult(true, "", null);
    }

    private static (bool Opened, string Error, Dictionary<string, DateTime> ExpiryByThumbprint) LoadRemoteStoreExpiries(
        string server,
        string storeName)
    {
        var map = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        var uncStore = $@"\\{server}\{storeName}";
        var handle = CertOpenStore(
            CertStoreProvSystem,
            0,
            IntPtr.Zero,
            CertSystemStoreLocalMachine | CertStoreReadOnlyFlag,
            uncStore);

        if (handle == IntPtr.Zero)
        {
            var win32 = Marshal.GetLastWin32Error();
            return (false, $"Win32 error {win32}", map);
        }

        try
        {
            var context = IntPtr.Zero;
            while ((context = CertEnumCertificatesInStore(handle, context)) != IntPtr.Zero)
            {
                using var cert = new X509Certificate2(context);
                map[IisService.Normalize(cert.Thumbprint)] = cert.NotAfter;
            }

            return (true, "", map);
        }
        finally
        {
            CertCloseStore(handle, 0);
        }
    }

    private static string FormatSslMode(int sslFlags) =>
        (sslFlags & 2) != 0
            ? ((sslFlags & 1) != 0 ? "CCS + SNI" : "CCS")
            : ((sslFlags & 1) != 0 ? "SNI" : "IP-based / no SNI");

    private static FarmBindingRow ErrorRow(string server, string message) => new()
    {
        ServerName = server,
        SiteName = "(connection/discovery error)",
        CertificateStatus = $"Query failed: {message}"
    };

    private static bool IsLocalServer(string server) =>
        server is "." or "localhost" or "127.0.0.1" ||
        string.Equals(server, Environment.MachineName, StringComparison.OrdinalIgnoreCase);

    public sealed record FarmDriftTarget(
        string GroupKey,
        string SiteName,
        string HostName,
        string BindingInformation,
        string SourceServer,
        string SourceThumbprint,
        string SourceExpiry,
        string TargetServer,
        string TargetSiteName,
        string TargetBindingInformation,
        string TargetCurrentThumbprint,
        string TargetSslMode,
        bool IsCcsGroup,
        string RecommendedAction);

    public static IReadOnlyList<FarmDriftTarget> BuildDriftRemediationPlan(IReadOnlyList<FarmBindingRow> rows)
    {
        var targets = new List<FarmDriftTarget>();
        var drifted = rows
            .Where(r => r.Consistency.StartsWith("DRIFT", StringComparison.OrdinalIgnoreCase) &&
                        !r.CertificateStatus.StartsWith("Query failed", StringComparison.OrdinalIgnoreCase))
            .GroupBy(r => !string.IsNullOrWhiteSpace(r.HostName)
                ? $"HOST:{r.HostName.Trim().ToLowerInvariant()}|{ExtractPort(r.BindingInformation)}"
                : $"BIND:{r.SiteName}|{r.BindingInformation}", StringComparer.OrdinalIgnoreCase);

        foreach (var group in drifted)
        {
            var members = group.ToList();
            var authoritative = members
                .Where(m => !string.IsNullOrWhiteSpace(m.CertificateThumbprint) &&
                            !m.CertificateStatus.StartsWith("Expired", StringComparison.OrdinalIgnoreCase) &&
                            !m.CertificateStatus.StartsWith("Missing", StringComparison.OrdinalIgnoreCase))
                .OrderByDescending(m => string.Equals(m.CertificateStatus, "Present", StringComparison.OrdinalIgnoreCase))
                .ThenByDescending(m => m.CertificateExpiry, StringComparer.Ordinal)
                .FirstOrDefault()
                ?? members.FirstOrDefault(m => !string.IsNullOrWhiteSpace(m.CertificateThumbprint));

            if (authoritative is null)
                continue;

            var authThumb = IisService.Normalize(authoritative.CertificateThumbprint);
            foreach (var member in members)
            {
                var memberThumb = IisService.Normalize(member.CertificateThumbprint);
                if (string.Equals(memberThumb, authThumb, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(member.SslMode, authoritative.SslMode, StringComparison.OrdinalIgnoreCase))
                    continue;

                var usesCcs = member.SslMode.Contains("CCS", StringComparison.OrdinalIgnoreCase) ||
                              authoritative.SslMode.Contains("CCS", StringComparison.OrdinalIgnoreCase);
                var action = usesCcs
                    ? $"Sync CCS certificate file for {(string.IsNullOrWhiteSpace(member.HostName) ? member.SiteName : member.HostName)}"
                    : $"Update IIS/HTTP.sys binding on {member.ServerName} to {authThumb}";

                targets.Add(new FarmDriftTarget(
                    group.Key,
                    member.SiteName,
                    member.HostName,
                    member.BindingInformation,
                    authoritative.ServerName,
                    authThumb,
                    authoritative.CertificateExpiry,
                    member.ServerName,
                    member.SiteName,
                    member.BindingInformation,
                    memberThumb,
                    member.SslMode,
                    usesCcs,
                    action));
            }
        }

        return targets;
    }

    public static string ResolveServerCcsUncPath(string server, string configuredStorePath)
    {
        var path = (configuredStorePath ?? "").Trim();
        if (path.Length == 0)
            return "";
        if (path.StartsWith(@"\\", StringComparison.Ordinal) || IsLocalServer(server))
            return path;
        if (path.Length >= 2 && path[1] == ':')
        {
            var drive = char.ToUpperInvariant(path[0]);
            var remainder = path[2..].TrimStart('\\', '/');
            return $@"\\{ToUncHost(server)}\{drive}$\{remainder}";
        }
        return path;
    }

    public async Task<(bool Ok, string Summary, IReadOnlyList<string> Details)> RemediateDriftAsync(
        IReadOnlyList<FarmDriftTarget> targets,
        string? pfxFilePath,
        string? pfxPassword,
        IisService localIis,
        BackupService backupService,
        CcsState localCcs,
        CancellationToken cancellationToken = default)
    {
        if (targets.Count == 0)
            return (true, "No farm drift items needed changes.", Array.Empty<string>());

        return await Task.Run(() =>
        {
            var details = new List<string>();
            var fixedCount = 0;
            byte[]? providedPfxBytes = !string.IsNullOrWhiteSpace(pfxFilePath) && File.Exists(pfxFilePath)
                ? File.ReadAllBytes(pfxFilePath)
                : null;

            foreach (var target in targets)
            {
                cancellationToken.ThrowIfCancellationRequested();

                try
                {
                    if (target.IsCcsGroup && !string.IsNullOrWhiteSpace(target.HostName))
                    {
                        var storePath = ReadServerCcsStorePath(target.TargetServer, localCcs.StorePath);
                        if (string.IsNullOrWhiteSpace(storePath))
                        {
                            details.Add($"{target.TargetServer} ({target.HostName}): Skipped — CCS folder path could not be discovered on {target.TargetServer}.");
                            continue;
                        }

                        var uncDir = ResolveServerCcsUncPath(target.TargetServer, storePath);
                        var pfxBytes = providedPfxBytes ?? TryExportLocalCertWithKey(target.SourceThumbprint, pfxPassword ?? "");
                        if (pfxBytes is null)
                        {
                            details.Add($"{target.TargetServer} ({target.HostName}): Skipped — pick a .pfx file or run on a server with an exportable copy of {target.SourceThumbprint}.");
                            continue;
                        }

                        Directory.CreateDirectory(uncDir);
                        var destFile = Path.Combine(uncDir, $"{target.HostName.Trim()}.pfx");
                        if (File.Exists(destFile))
                        {
                            var backupCopy = Path.Combine(backupService.BackupFolder, $"farm-ccs-{target.TargetServer}-{target.HostName.Trim()}-{DateTime.Now:yyyyMMddHHmmss}.pfx");
                            Directory.CreateDirectory(backupService.BackupFolder);
                            File.Copy(destFile, backupCopy, overwrite: true);
                        }

                        var tempPath = destFile + ".tmp-" + Guid.NewGuid().ToString("N")[..6];
                        File.WriteAllBytes(tempPath, pfxBytes);
                        File.Move(tempPath, destFile, overwrite: true);
                        fixedCount++;
                        details.Add($"{target.TargetServer} ({target.HostName}): Synced CCS file {destFile}.");
                        continue;
                    }

                    if (IsLocalServer(target.TargetServer))
                    {
                        if (providedPfxBytes is not null)
                        {
                            using var imported = X509CertificateLoader.LoadPkcs12(
                                providedPfxBytes,
                                pfxPassword ?? "",
                                X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.PersistKeySet);
                            using var localStore = new X509Store(StoreName.My, StoreLocation.LocalMachine);
                            localStore.Open(OpenFlags.ReadWrite);
                            localStore.Add(imported);
                        }

                        var localBindings = localIis.GetHttpsBindings();
                        var match = localBindings.FirstOrDefault(b =>
                            string.Equals(b.SiteName, target.TargetSiteName, StringComparison.OrdinalIgnoreCase) &&
                            string.Equals(b.BindingInformation, target.TargetBindingInformation, StringComparison.OrdinalIgnoreCase));

                        if (match is null)
                        {
                            details.Add($"{target.TargetServer} ({target.TargetSiteName}): Matching local HTTPS binding '{target.TargetBindingInformation}' was not found.");
                            continue;
                        }

                        localIis.AssignCertificate(match, target.SourceThumbprint, "My", backupService);
                        fixedCount++;
                        details.Add($"{target.TargetServer} ({target.TargetSiteName}): Bound local certificate {target.SourceThumbprint}.");
                    }
                    else
                    {
                        var cache = new Dictionary<string, (bool Opened, string Error, Dictionary<string, DateTime> ExpiryByThumbprint)>(StringComparer.OrdinalIgnoreCase);
                        var remoteHasCert = LookupRemoteCertificate(target.TargetServer, "My", target.SourceThumbprint, cache);
                        if (!remoteHasCert.StoreOpened)
                        {
                            details.Add($"{target.TargetServer} ({target.TargetSiteName}): Could not open remote LocalMachine\\My store ({remoteHasCert.Error}).");
                            continue;
                        }
                        if (remoteHasCert.NotAfter is null)
                        {
                            details.Add($"{target.TargetServer} ({target.TargetSiteName}): Certificate {target.SourceThumbprint} is not installed in {target.TargetServer}\\LocalMachine\\My (import the .pfx locally or switch to CCS).");
                            continue;
                        }

                        UpdateRemoteApplicationHostBinding(
                            target.TargetServer,
                            target.TargetSiteName,
                            target.TargetBindingInformation,
                            target.SourceThumbprint,
                            backupService.BackupFolder);
                        fixedCount++;
                        details.Add($"{target.TargetServer} ({target.TargetSiteName}): Updated remote IIS binding to {target.SourceThumbprint}.");
                    }
                }
                catch (Exception ex)
                {
                    details.Add($"{target.TargetServer} ({target.TargetSiteName}): Failed — {ex.Message}");
                }
            }

            var ok = fixedCount > 0 && fixedCount == targets.Count;
            var summary = $"Updated {fixedCount} of {targets.Count} drifted farm binding(s).";
            return (ok, summary, (IReadOnlyList<string>)details);
        }, cancellationToken);
    }

    private static string ReadServerCcsStorePath(string server, string localFallback)
    {
        if (IsLocalServer(server) && !string.IsNullOrWhiteSpace(localFallback))
            return localFallback;

        try
        {
            using var hklm = RegistryKey.OpenRemoteBaseKey(RegistryHive.LocalMachine, server, RegistryView.Registry64);
            using var ccsKey = hklm.OpenSubKey(CcsNativeStore.CcsRegistryPath, writable: false);
            var val = ccsKey?.GetValue("CertStoreLocation") as string ?? ccsKey?.GetValue("PhysicalPath") as string;
            return val?.Trim() ?? "";
        }
        catch
        {
            return localFallback;
        }
    }

    private static byte[]? TryExportLocalCertWithKey(string thumbprint, string password)
    {
        try
        {
            var normalized = IisService.Normalize(thumbprint);
            using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadOnly);
            var match = store.Certificates
                .FirstOrDefault(c => c.HasPrivateKey && string.Equals(IisService.Normalize(c.Thumbprint), normalized, StringComparison.OrdinalIgnoreCase));
            return match?.Export(X509ContentType.Pfx, password);
        }
        catch
        {
            return null;
        }
    }

    private static void UpdateRemoteApplicationHostBinding(
        string server,
        string siteName,
        string bindingInfo,
        string thumbprint,
        string backupFolder)
    {
        if (!IsValidHostTarget(server))
            throw new InvalidOperationException($"Rejected invalid remote server name '{server}'.");

        var uncHost = ToUncHost(server);
        var configPath = $@"\\{uncHost}\ADMIN$\System32\inetsrv\config\applicationHost.config";
        Directory.CreateDirectory(backupFolder);
        var safeFileServer = uncHost.Replace(':', '_');
        var backupPath = Path.Combine(backupFolder, $"farm-applicationHost-{safeFileServer}-{DateTime.Now:yyyyMMddHHmmss}.config");
        File.Copy(configPath, backupPath, overwrite: true);

        XDocument doc;
        var xmlSettings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };
        using (var reader = XmlReader.Create(configPath, xmlSettings))
        {
            doc = XDocument.Load(reader, LoadOptions.PreserveWhitespace);
        }

        var binding = doc.Descendants("site")
            .Where(s => string.Equals((string?)s.Attribute("name"), siteName, StringComparison.OrdinalIgnoreCase))
            .SelectMany(s => s.Element("bindings")?.Elements("binding") ?? Enumerable.Empty<XElement>())
            .FirstOrDefault(b =>
                string.Equals((string?)b.Attribute("protocol"), "https", StringComparison.OrdinalIgnoreCase) &&
                string.Equals((string?)b.Attribute("bindingInformation"), bindingInfo, StringComparison.OrdinalIgnoreCase))
            ?? throw new InvalidOperationException($"Binding '{bindingInfo}' on site '{siteName}' was not found in remote applicationHost.config.");

        binding.SetAttributeValue("certificateHash", IisService.Normalize(thumbprint));
        binding.SetAttributeValue("certificateStoreName", "My");

        var tempConfigPath = configPath + $".tmp-{Guid.NewGuid():N}";
        try
        {
            doc.Save(tempConfigPath, SaveOptions.DisableFormatting);
            File.Move(tempConfigPath, configPath, overwrite: true);
        }
        finally
        {
            if (File.Exists(tempConfigPath))
                File.Delete(tempConfigPath);
        }
    }

    public static string SummarizeRemoteTlsParity(IReadOnlyList<string> servers)
    {
        if (servers.Count == 0)
            return "TLS parity: no servers audited yet.";

        var notes = new List<string>();
        foreach (var server in servers.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                using var hklm = IsLocalServer(server)
                    ? RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64)
                    : RegistryKey.OpenRemoteBaseKey(RegistryHive.LocalMachine, server, RegistryView.Registry64);

                var tls12 = ReadProtocolEnabled(hklm, "TLS 1.2");
                var tls10 = ReadProtocolEnabled(hklm, "TLS 1.0");
                notes.Add($"{server}: TLS 1.2={tls12}, TLS 1.0={tls10}");
            }
            catch
            {
                notes.Add($"{server}: TLS registry unreachable");
            }
        }

        return "Server TLS policy parity — " + string.Join("  |  ", notes);
    }

    public async Task<(int Checked, int Mismatches, int Failures)> ProbeFarmNodesDirectlyAsync(
        IReadOnlyList<FarmBindingRow> rows,
        CancellationToken cancellationToken = default)
    {
        var eligible = rows
            .Where(r => !r.CertificateStatus.StartsWith("Query failed", StringComparison.OrdinalIgnoreCase))
            .ToList();
        var tasks = eligible.Select(row => ProbeSingleNodeDirectlyAsync(row, cancellationToken));
        var results = await Task.WhenAll(tasks).ConfigureAwait(false);

        var mismatches = results.Count(r => r.IsMismatch);
        var failures = results.Count(r => !r.Connected);
        return (eligible.Count, mismatches, failures);
    }

    private static async Task<(bool Connected, bool IsMismatch)> ProbeSingleNodeDirectlyAsync(
        FarmBindingRow row,
        CancellationToken cancellationToken)
    {
        var port = int.TryParse(ExtractPort(row.BindingInformation), NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsed) &&
                   parsed is > 0 and <= 65535
            ? parsed
            : 443;

        var connectHost = IsLocalServer(row.ServerName) ? "127.0.0.1" : row.ServerName.Trim();
        var sniHost = !string.IsNullOrWhiteSpace(row.HostName) ? row.HostName.Trim() : connectHost;

        try
        {
            IPAddress[] addresses;
            if (IPAddress.TryParse(connectHost, out var literalIp))
            {
                addresses = [literalIp];
            }
            else
            {
                addresses = await Dns.GetHostAddressesAsync(connectHost, cancellationToken).ConfigureAwait(false);
            }

            if (addresses.Length == 0)
            {
                row.DirectTlsStatus = $"Failed — DNS could not resolve '{row.ServerName}'";
                return (false, false);
            }

            using var tcp = new TcpClient(addresses[0].AddressFamily);
            using (var connectCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                connectCts.CancelAfter(TimeSpan.FromSeconds(5));
                await tcp.ConnectAsync(addresses[0], port, connectCts.Token).ConfigureAwait(false);
            }

            var presentedThumbprint = "";
            var tlsProto = "";
            var chainErrors = SslPolicyErrors.None;

            using var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false, (_, cert, _, errors) =>
            {
                chainErrors = errors;
                if (cert is not null)
                    presentedThumbprint = IisService.Normalize(cert.GetCertHashString());
                return true; // Capture exact node certificate even if mismatched/expired so operator sees true drift.
            });

            using (var hsCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
            {
                hsCts.CancelAfter(TimeSpan.FromSeconds(6));
                var options = new SslClientAuthenticationOptions
                {
                    TargetHost = sniHost,
                    CertificateRevocationCheckMode = X509RevocationMode.NoCheck
                };
                await ssl.AuthenticateAsClientAsync(options, hsCts.Token).ConfigureAwait(false);
                tlsProto = ssl.SslProtocol.ToString();
                if (presentedThumbprint.Length == 0 && ssl.RemoteCertificate is not null)
                    presentedThumbprint = IisService.Normalize(ssl.RemoteCertificate.GetCertHashString());
            }

            var verdict = FormatDirectNodeTlsVerdict(
                presentedThumbprint,
                row.CertificateThumbprint,
                tlsProto,
                chainErrors);
            row.DirectTlsThumbprint = presentedThumbprint;
            row.DirectTlsStatus = verdict.Status;
            return (true, verdict.IsMismatch);
        }
        catch (Exception ex) when (ex is SocketException or OperationCanceledException or IOException or AuthenticationException)
        {
            row.DirectTlsStatus = $"Failed ({connectHost}:{port}) — {ex.Message}";
            return (false, false);
        }
    }

    internal static (string Status, bool IsMismatch) FormatDirectNodeTlsVerdict(
        string presentedThumbprint,
        string expectedThumbprint,
        string tlsProtocol,
        SslPolicyErrors policyErrors)
    {
        var normPresented = IisService.Normalize(presentedThumbprint);
        var normExpected = IisService.Normalize(expectedThumbprint);
        var shortThumb = normPresented.Length > 8 ? normPresented[..8] + "…" : normPresented;

        if (normExpected.Length > 0 && !string.Equals(normPresented, normExpected, StringComparison.OrdinalIgnoreCase))
            return ($"NODE MISMATCH ({tlsProtocol}, served {shortThumb}, expected {(normExpected.Length > 8 ? normExpected[..8] + "…" : normExpected)})", true);

        if (policyErrors != SslPolicyErrors.None)
            return ($"Chain/Name warning ({tlsProtocol}, {policyErrors}, cert {shortThumb})", true);

        return ($"OK ({tlsProtocol}, {shortThumb})", false);
    }

    private static string ReadProtocolEnabled(RegistryKey hklm, string protocol)
    {
        using var key = hklm.OpenSubKey($@"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\{protocol}\Server", false);
        if (key is null) return "default";
        var enabled = key.GetValue("Enabled");
        if (enabled is int e)
            return e == 0 ? "OFF" : "ON";
        return "default";
    }

    private static string ExtractPort(string bindingInfo)
    {
        var last = bindingInfo.LastIndexOf(':');
        if (last <= 0) return "443";
        var prev = bindingInfo.LastIndexOf(':', last - 1);
        return prev >= 0 ? bindingInfo[(prev + 1)..last] : "443";
    }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CertOpenStore(
        uint storeProvider,
        uint msgAndCertEncodingType,
        IntPtr cryptProv,
        uint flags,
        string pvPara);

    [DllImport("crypt32.dll", SetLastError = true)]
    private static extern IntPtr CertEnumCertificatesInStore(
        IntPtr hCertStore,
        IntPtr pPrevCertContext);

    [DllImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CertCloseStore(
        IntPtr hCertStore,
        uint dwFlags);
}
