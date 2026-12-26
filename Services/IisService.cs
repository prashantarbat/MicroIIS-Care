using Microsoft.Web.Administration;
using MicronIISSSLManager.Models;
using System.Security.Cryptography.X509Certificates;

namespace MicronIISSSLManager.Services;

public sealed class IisService
{
    public IReadOnlyList<BindingRecord> GetHttpsBindings(int renewalWindowDays = 30)
    {
        var rows = new List<BindingRecord>();
        var openStores = new Dictionary<string, X509Store>(StringComparer.OrdinalIgnoreCase);
        using var manager = new ServerManager();
        try
        {
            foreach (var site in manager.Sites)
            {
                var poolName = site.Applications["/"]?.ApplicationPoolName ?? "";
                var pool = poolName.Length > 0
                    ? manager.ApplicationPools.FirstOrDefault(p => string.Equals(p.Name, poolName, StringComparison.OrdinalIgnoreCase))
                    : null;
                var poolState = pool is null ? "" : pool.State.ToString();
                var poolIdentity = ResolvePoolIdentity(pool, poolName);

                foreach (var binding in site.Bindings)
                {
                    if (!string.Equals(binding.Protocol, "https", StringComparison.OrdinalIgnoreCase))
                        continue;

                    var (ip, port, host) = ParseBindingInformation(binding.BindingInformation);
                    var flags = (int)binding.SslFlags;
                    var hash = binding.CertificateHash is { Length: > 0 }
                        ? Convert.ToHexString(binding.CertificateHash)
                        : "";
                    var store = string.IsNullOrWhiteSpace(binding.CertificateStoreName) ? "My" : binding.CertificateStoreName;

                    var certInfo = ResolveCertificate(hash, store, host, renewalWindowDays, openStores);
                    var staplingDisabled = (flags & 32) != 0;
                    var ocspStatus = staplingDisabled
                        ? "Disabled in IIS binding (DisableOcspStapling)"
                        : !certInfo.HasOcspUrl
                            ? "No OCSP URL in certificate AIA"
                            : "Ready (IIS stapling enabled, AIA OCSP present)";

                    rows.Add(new BindingRecord
                    {
                        SiteName = site.Name,
                        SiteId = site.Id,
                        Protocol = binding.Protocol,
                        BindingInformation = binding.BindingInformation,
                        IpAddress = ip,
                        Port = port,
                        HostName = host,
                        SslFlags = flags,
                        CertificateThumbprint = hash,
                        CertificateStore = store,
                        CertificateSubject = certInfo.Subject,
                        CertificateExpiry = certInfo.Expiry,
                        CertificateStatus = certInfo.Status,
                        CertificateMismatchDetail = certInfo.MismatchDetail,
                        OcspStaplingStatus = ocspStatus,
                        AppPoolName = poolName,
                        AppPoolState = poolState,
                        AppPoolIdentity = poolIdentity
                    });
                }
            }
        }
        finally
        {
            foreach (var s in openStores.Values)
                s.Dispose();
        }
        return rows.OrderBy(x => x.SiteName).ThenBy(x => x.HostName).ToList();
    }

    /// <summary>Lists every IIS website name, sorted, for pickers that add a new binding.</summary>
    public IReadOnlyList<string> GetSiteNames()
    {
        using var manager = new ServerManager();
        return manager.Sites
            .Select(s => s.Name)
            .OrderBy(n => n, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    /// <summary>
    /// Reads the plain HTTP bindings. The HTTPS coverage audit uses them to find websites that
    /// never use TLS or that still answer on port 80.
    /// </summary>
    public IReadOnlyList<PlainHttpBinding> GetPlainHttpBindings()
    {
        var rows = new List<PlainHttpBinding>();
        using var manager = new ServerManager();
        foreach (var site in manager.Sites)
        foreach (var binding in site.Bindings)
        {
            if (!string.Equals(binding.Protocol, "http", StringComparison.OrdinalIgnoreCase))
                continue;

            var (ip, port, host) = ParseBindingInformation(binding.BindingInformation);
            rows.Add(new PlainHttpBinding
            {
                SiteName = site.Name,
                SiteId = site.Id,
                BindingInformation = binding.BindingInformation,
                IpAddress = ip,
                Port = port,
                HostName = host,
                PhysicalPath = site.Applications.FirstOrDefault(a => a.Path == "/")
                    ?.VirtualDirectories.FirstOrDefault(v => v.Path == "/")
                    ?.PhysicalPath ?? ""
            });
        }
        return rows.OrderBy(x => x.SiteName).ThenBy(x => x.HostName).ToList();
    }

    /// <summary>
    /// Splits IIS <c>BindingInformation</c> (<c>ip:port:host</c>) from the right so IPv6 literals
    /// containing colons (such as <c>[2001:db8::1]:443:site</c> or <c>[::]:443:</c>) stay intact.
    /// </summary>
    public static (string IpAddress, int Port, string HostName) ParseBindingInformation(string bindingInformation)
    {
        if (string.IsNullOrWhiteSpace(bindingInformation))
            return ("", 443, "");

        var text = bindingInformation.Trim();
        var lastColon = text.LastIndexOf(':');
        if (lastColon <= 0)
            return (text, 443, "");

        var prevColon = text.LastIndexOf(':', lastColon - 1);
        if (prevColon < 0)
        {
            var fallbackPort = int.TryParse(text[(lastColon + 1)..], out var p) && p is > 0 and <= 65535 ? p : 443;
            return (text[..lastColon].Trim(), fallbackPort, "");
        }

        var ip = text[..prevColon].Trim();
        var portText = text[(prevColon + 1)..lastColon].Trim();
        var host = text[(lastColon + 1)..].Trim();
        var port = int.TryParse(portText, out var parsed) && parsed is > 0 and <= 65535 ? parsed : 443;
        return (ip, port, host);
    }


    public BindingBackupRecord AssignCertificate(
        BindingRecord selected,
        string thumbprint,
        string storeName,
        BackupService? backupService = null)
    {
        using var manager = new ServerManager();

        var site = manager.Sites.FirstOrDefault(s =>
            s.Id == selected.SiteId && s.Name == selected.SiteName)
            ?? throw new InvalidOperationException(
                "The selected IIS website no longer exists.");

        var binding = site.Bindings.FirstOrDefault(b =>
            string.Equals(b.Protocol, "https", StringComparison.OrdinalIgnoreCase) &&
            string.Equals(b.BindingInformation, selected.BindingInformation,
                StringComparison.OrdinalIgnoreCase));

        if (binding is null)
            throw new InvalidOperationException(
                "The selected HTTPS binding no longer exists.");

        int oldFlags = (int)binding.SslFlags;

        if (oldFlags != selected.SslFlags)
            throw new InvalidOperationException(
                "SSL flags changed since discovery. Refresh the list and review the binding again.");

        // CCS files are managed through the dedicated store-file workflow, not through IIS hash assignment.
        if ((oldFlags & 2) != 0)
            throw new InvalidOperationException(
                "CCS binding detected. Manage its certificate through the Central Certificate Store workflow.");

        using var cert = FindCertificate(thumbprint, storeName);

        if (cert is null || !cert.HasPrivateKey)
            throw new InvalidOperationException(
                "Certificate not found in LocalMachine store or private key is unavailable.");

        // Capture existing certificate association for rollback.
        var previousHash = binding.CertificateHash?.ToArray();
        string previousStore = binding.CertificateStoreName;

        var activeBackupService = backupService ?? new BackupService();

        // Snapshot the HTTP.sys mapping as well, so a rollback can restore the mapping even when
        // IIS config and HTTP.sys disagree about what is served.
        HttpSysSslMapping? previousMapping = CapturePreviousMapping(selected);

        var backup = activeBackupService.CreateBackup(
            selected,
            previousHash,
            previousStore,
            oldFlags,
            previousMapping);

        try
        {
            // Update certificate association without changing SSL flags.
            binding.CertificateHash = cert.GetCertHash();
            binding.CertificateStoreName = storeName;

            if ((int)binding.SslFlags != oldFlags)
                throw new InvalidOperationException(
                    "SSL flags unexpectedly changed. Aborting assignment.");

            manager.CommitChanges();
        }
        catch (Exception assignmentError)
        {
            // Reverting this in-memory binding would prove nothing: the manager is disposed next
            // and a failed commit may already have written the new hash. Re-read the persisted
            // binding and restore only when the change actually landed.
            var recovery = RestorePersistedAssociation(
                selected, previousHash, previousStore, cert.GetCertHash());

            throw recovery.Length == 0
                ? assignmentError
                : new InvalidOperationException($"{assignmentError.Message} {recovery}", assignmentError);
        }

        return backup;
    }

    /// <summary>
    /// Writes the HTTP.sys SSL mapping for a non-CCS IIS binding using the thumbprint and store
    /// recorded on that IIS binding, recording a binding backup first.
    /// </summary>
    public (bool Ok, string Message, BindingBackupRecord? Backup) SyncHttpSysMapping(
        BindingRecord selected,
        BackupService? backupService = null)
    {
        if ((selected.SslFlags & 2) != 0)
            return (false, "CCS bindings resolve certificates from the central store; they do not use a thumbprint mapping.", null);

        if (string.IsNullOrWhiteSpace(selected.CertificateThumbprint))
            return (false, "The IIS binding records no certificate thumbprint to sync to HTTP.sys.", null);

        var key = SslMappingReconciler.ExpectedKey(selected);
        var httpSys = new HttpSysService();
        HttpSysSslMapping? previousMapping = null;
        try
        {
            previousMapping = httpSys.GetSslMappings().Mappings
                .FirstOrDefault(m => string.Equals(m.Key, key, StringComparison.OrdinalIgnoreCase));
        }
        catch
        {
            // Proceed even if pre-read fails; WriteMapping reports any failure.
        }

        using var cert = FindCertificate(selected.CertificateThumbprint, string.IsNullOrWhiteSpace(selected.CertificateStore) ? "My" : selected.CertificateStore);
        var hashBytes = cert?.GetCertHash();

        var backup = (backupService ?? new BackupService()).CreateBackup(
            selected,
            hashBytes,
            string.IsNullOrWhiteSpace(selected.CertificateStore) ? "My" : selected.CertificateStore,
            selected.SslFlags,
            previousMapping);

        var result = httpSys.WriteMapping(
            key,
            selected.CertificateThumbprint,
            string.IsNullOrWhiteSpace(selected.CertificateStore) ? "My" : selected.CertificateStore,
            previousMapping?.ApplicationId ?? "");

        return (result.Succeeded, result.Message, backup);
    }

    /// <summary>
    /// Converts a binding's SSL flags (for example enabling SNI or switching to CCS+SNI) behind a
    /// binding backup record. Switching to CCS requires a host name.
    /// </summary>
    public BindingBackupRecord ConvertBindingSslMode(
        BindingRecord selected,
        int targetSslFlags,
        BackupService? backupService = null)
    {
        if ((targetSslFlags & 2) != 0 && string.IsNullOrWhiteSpace(selected.HostName))
            throw new InvalidOperationException("A CCS binding requires a host name in BindingInformation.");

        if ((targetSslFlags & 2) != 0)
            targetSslFlags |= 1; // IIS requires SNI when CCS is enabled.

        using var manager = new ServerManager();
        var site = manager.Sites.FirstOrDefault(s => s.Id == selected.SiteId && s.Name == selected.SiteName)
                   ?? throw new InvalidOperationException("The selected IIS website no longer exists.");

        var binding = site.Bindings.FirstOrDefault(b =>
                          string.Equals(b.Protocol, "https", StringComparison.OrdinalIgnoreCase) &&
                          string.Equals(b.BindingInformation, selected.BindingInformation, StringComparison.OrdinalIgnoreCase))
                      ?? throw new InvalidOperationException("The selected HTTPS binding no longer exists.");

        var oldFlags = (int)binding.SslFlags;
        if (oldFlags != selected.SslFlags)
            throw new InvalidOperationException("SSL flags changed since discovery. Refresh IIS and try again.");

        var previousHash = binding.CertificateHash?.ToArray();
        var previousStore = binding.CertificateStoreName ?? "My";

        var previousMapping = CapturePreviousMapping(selected);

        var backup = (backupService ?? new BackupService()).CreateBackup(
            selected,
            previousHash,
            previousStore,
            oldFlags,
            previousMapping);

        try
        {
            binding.SslFlags = (SslFlags)targetSslFlags;
            if ((targetSslFlags & 2) != 0)
            {
                binding.CertificateHash = null;
                binding.CertificateStoreName = null;
            }

            manager.CommitChanges();
        }
        catch (Exception modeError)
        {
            var recovery = RestorePersistedFlagsAndAssociation(
                selected, oldFlags, previousHash, previousStore, targetSslFlags);
            throw recovery.Length == 0
                ? modeError
                : new InvalidOperationException($"{modeError.Message} {recovery}", modeError);
        }

        return backup;
    }

    /// <summary>
    /// Restarts an IIS site (and recycles its application pools when started) so IIS flushes any
    /// cached TLS certificate for that site.
    /// </summary>
    public string RestartSite(long siteId, string siteName)
    {
        using var manager = new ServerManager();
        var site = manager.Sites.FirstOrDefault(s => s.Id == siteId && s.Name == siteName)
                   ?? manager.Sites.FirstOrDefault(s => string.Equals(s.Name, siteName, StringComparison.OrdinalIgnoreCase))
                   ?? throw new InvalidOperationException($"Website '{siteName}' no longer exists.");

        var recycledPools = new List<string>();
        foreach (var poolName in site.Applications
                     .Select(a => a.ApplicationPoolName)
                     .Where(n => !string.IsNullOrWhiteSpace(n))
                     .Distinct(StringComparer.OrdinalIgnoreCase))
        {
            var pool = manager.ApplicationPools.FirstOrDefault(p =>
                string.Equals(p.Name, poolName, StringComparison.OrdinalIgnoreCase));
            if (pool is { State: ObjectState.Started })
            {
                pool.Recycle();
                recycledPools.Add(pool.Name);
            }
        }

        if (site.State == ObjectState.Started)
        {
            site.Stop();
            try
            {
                site.Start();
            }
            catch (Exception startEx)
            {
                throw new InvalidOperationException(
                    $"Website '{site.Name}' was stopped for restart, but could not be started again: {startEx.Message}",
                    startEx);
            }
        }
        else
        {
            site.Start();
        }

        return recycledPools.Count > 0
            ? $"Restarted site '{site.Name}' and recycled app pool(s): {string.Join(", ", recycledPools)}."
            : $"Restarted site '{site.Name}'.";
    }

    public static (bool Ok, string Message) RestartW3Svc()
    {
        try
        {
            var netExe = Path.Combine(Environment.SystemDirectory, "net.exe");
            foreach (var action in new[] { "stop w3svc /y", "start w3svc" })
            {
                var psi = new System.Diagnostics.ProcessStartInfo(netExe, action)
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                using var proc = System.Diagnostics.Process.Start(psi)
                    ?? throw new InvalidOperationException($"Failed to start net.exe {action}.");
                var stdoutTask = proc.StandardOutput.ReadToEndAsync();
                var stderrTask = proc.StandardError.ReadToEndAsync();
                if (!proc.WaitForExit(30000))
                {
                    try { proc.Kill(true); } catch { /* best effort */ }
                    return (false, $"net.exe {action} timed out after 30 seconds.");
                }
                _ = stdoutTask.GetAwaiter().GetResult();
                var stderr = stderrTask.GetAwaiter().GetResult();
                // net stop w3svc returns 2 if service is already stopped; allow start to proceed.
                if (proc.ExitCode != 0 && !(action.StartsWith("stop", StringComparison.Ordinal) && proc.ExitCode == 2))
                    return (false, $"net.exe {action} exited with code {proc.ExitCode}: {stderr.Trim()}");
            }
            return (true, "Restarted Windows IIS Web Publishing Service (W3SVC).");
        }
        catch (Exception ex)
        {
            return (false, $"Could not restart W3SVC: {ex.Message}");
        }
    }

    private static string SchannelStampPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "MICRON",
        "IIS-SSL-Manager",
        "tls-hardening-applied.txt");

    public static void RecordSchannelChange()
    {
        try
        {
            var dir = Path.GetDirectoryName(SchannelStampPath);
            if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);
            File.WriteAllText(SchannelStampPath, DateTimeOffset.UtcNow.ToString("O"));
        }
        catch
        {
            // Non-fatal if %ProgramData% is locked.
        }
    }

    public static bool IsRebootPendingSinceSchannelChange()
    {
        try
        {
            if (!File.Exists(SchannelStampPath)) return false;
            var txt = File.ReadAllText(SchannelStampPath).Trim();
            if (!DateTimeOffset.TryParse(txt, out var stamp)) return false;
            var bootUtc = DateTimeOffset.UtcNow.AddMilliseconds(-Environment.TickCount64);
            return stamp > bootUtc;
        }
        catch
        {
            return false;
        }
    }

    public static IReadOnlyList<string> AnalyzeBindingHealth(
        IReadOnlyList<BindingRecord> bindings,
        HttpSysSslDiscovery httpSys,
        CcsState ccs,
        IReadOnlyList<CcsBindingResolution>? ccsRows = null) =>
        AnalyzeDetailedHealth(bindings, httpSys, ccs, ccsRows)
            .Select(f => f.Message)
            .ToList();

    /// <summary>
    /// Structured version of <see cref="AnalyzeBindingHealth"/> that tags every finding with
    /// severity, target binding/endpoint metadata, and the recommended UI remediation action.
    /// </summary>
    public static IReadOnlyList<HealthFinding> AnalyzeDetailedHealth(
        IReadOnlyList<BindingRecord> bindings,
        HttpSysSslDiscovery httpSys,
        CcsState ccs,
        IReadOnlyList<CcsBindingResolution>? ccsRows = null)
    {
        var findings = new List<HealthFinding>();

        // 1. Configured IIS certificate host/key/store/expiry mismatches (even before live TLS probe)
        foreach (var b in bindings)
        {
            if (b.CertificateMismatchDetail.Length > 0)
            {
                findings.Add(new HealthFinding
                {
                    Severity = "Critical",
                    Category = "Wrong certificate for domain",
                    Target = $"{b.SiteName} ({b.BindingInformation})",
                    Message = $"Wrong certificate for domain/subdomain: Site '{b.SiteName}' ({b.BindingInformation}) expects '{b.HostName}'. {b.CertificateMismatchDetail}.",
                    ActionLabel = (b.SslFlags & 2) == 0 ? "Assign compatible certificate…" : "Inspect binding",
                    ActionKind = (b.SslFlags & 2) == 0 ? FindingActionKind.AssignCertificate : FindingActionKind.InspectBinding,
                    SiteName = b.SiteName,
                    BindingInformation = b.BindingInformation,
                    HostName = b.HostName
                });
            }

            if (b.CertificateStatus.Contains("No private key", StringComparison.OrdinalIgnoreCase))
            {
                findings.Add(new HealthFinding
                {
                    Severity = "Critical",
                    Category = "Missing private key",
                    Target = $"{b.SiteName} ({b.BindingInformation})",
                    Message = $"Missing private key: Site '{b.SiteName}' ({b.BindingInformation}) certificate lacks a usable private key.",
                    ActionLabel = "Assign valid certificate…",
                    ActionKind = FindingActionKind.AssignCertificate,
                    SiteName = b.SiteName,
                    BindingInformation = b.BindingInformation,
                    HostName = b.HostName
                });
            }
            else if (b.CertificateStatus.Contains("Missing from store", StringComparison.OrdinalIgnoreCase))
            {
                findings.Add(new HealthFinding
                {
                    Severity = "Critical",
                    Category = "Missing certificate",
                    Target = $"{b.SiteName} ({b.BindingInformation})",
                    Message = $"Missing certificate: Site '{b.SiteName}' ({b.BindingInformation}) points to thumbprint {b.CertificateThumbprint}, which was not found in LocalMachine\\{b.CertificateStore}.",
                    ActionLabel = "Assign certificate…",
                    ActionKind = FindingActionKind.AssignCertificate,
                    SiteName = b.SiteName,
                    BindingInformation = b.BindingInformation,
                    HostName = b.HostName
                });
            }
            else if (b.CertificateStatus.Contains("Expired", StringComparison.OrdinalIgnoreCase))
            {
                findings.Add(new HealthFinding
                {
                    Severity = "Critical",
                    Category = "Expired certificate",
                    Target = $"{b.SiteName} ({b.BindingInformation})",
                    Message = $"Expired certificate on IIS binding: Site '{b.SiteName}' ({b.BindingInformation}) expired on {b.CertificateExpiry}.",
                    ActionLabel = "Assign / renew certificate…",
                    ActionKind = FindingActionKind.AssignCertificate,
                    SiteName = b.SiteName,
                    BindingInformation = b.BindingInformation,
                    HostName = b.HostName
                });
            }
            else if (b.CertificateStatus.Contains("Expires within", StringComparison.OrdinalIgnoreCase))
            {
                findings.Add(new HealthFinding
                {
                    Severity = "Warning",
                    Category = "Certificate expiring soon",
                    Target = $"{b.SiteName} ({b.BindingInformation})",
                    Message = $"Certificate expiring soon on IIS binding: Site '{b.SiteName}' ({b.BindingInformation}) expires on {b.CertificateExpiry} ({b.CertificateStatus}).",
                    ActionLabel = "Assign / renew certificate…",
                    ActionKind = FindingActionKind.AssignCertificate,
                    SiteName = b.SiteName,
                    BindingInformation = b.BindingInformation,
                    HostName = b.HostName
                });
            }
        }

        // 2. Non-SNI endpoint sharing groups
        var nonSniGroups = bindings
            .Where(b => (b.SslFlags & 3) == 0)
            .GroupBy(b => $"{HttpSysSslMapping.NormalizeIp(b.IpAddress)}:{b.Port}", StringComparer.OrdinalIgnoreCase)
            .Where(g => g.Count() > 1);

        foreach (var group in nonSniGroups)
        {
            var first = group.First();
            var sites = string.Join(", ", group.Select(b => $"{b.SiteName} ({b.DisplayHost})"));
            findings.Add(new HealthFinding
            {
                Severity = "Warning",
                Category = "Shared non-SNI endpoint",
                Target = group.Key,
                Message = $"Shared non-SNI endpoint {group.Key}: {sites} all share one certificate.",
                ActionLabel = "Inspect binding",
                ActionKind = FindingActionKind.InspectBinding,
                SiteName = first.SiteName,
                BindingInformation = first.BindingInformation,
                HostName = first.HostName
            });
        }

        // 3. Wildcard vs specific-IP shadowing on the same port (non-SNI)
        foreach (var portGroup in bindings.Where(b => (b.SslFlags & 3) == 0).GroupBy(b => b.Port))
        {
            var hasWildcard = portGroup.Any(b => IsWildcardAddress(b.IpAddress));
            var specifics = portGroup.Where(b => !IsWildcardAddress(b.IpAddress)).ToList();
            if (hasWildcard && specifics.Count > 0)
            {
                findings.Add(new HealthFinding
                {
                    Severity = "Warning",
                    Category = "IP shadowing",
                    Target = $"Port {portGroup.Key}",
                    Message = $"Port {portGroup.Key} mixes wildcard and specific-IP non-SNI bindings ({string.Join(", ", specifics.Select(s => s.IpAddress))}); HTTP.sys serves specific-IP bindings separately from 0.0.0.0.",
                    ActionLabel = "Inspect binding",
                    ActionKind = FindingActionKind.InspectBinding,
                    SiteName = specifics[0].SiteName,
                    BindingInformation = specifics[0].BindingInformation
                });
            }
        }

        // 4. Mixed CCS and non-CCS on the same port
        foreach (var portGroup in bindings.GroupBy(b => b.Port))
        {
            var hasCcs = portGroup.Any(b => (b.SslFlags & 2) != 0);
            var hasNonCcsNoSni = portGroup.Any(b => (b.SslFlags & 3) == 0);
            if (hasCcs && hasNonCcsNoSni)
            {
                var first = portGroup.First();
                findings.Add(new HealthFinding
                {
                    Severity = "Warning",
                    Category = "Mixed SSL modes",
                    Target = $"Port {portGroup.Key}",
                    Message = $"Port {portGroup.Key} has both CCS and non-SNI IP-based bindings; verify HTTP.sys precedence carefully.",
                    ActionLabel = "Inspect binding",
                    ActionKind = FindingActionKind.InspectBinding,
                    SiteName = first.SiteName,
                    BindingInformation = first.BindingInformation
                });
            }
        }

        // 5. CCS bindings when CCS is disabled or individual store resolution fails
        var ccsBindings = bindings.Where(b => (b.SslFlags & 2) != 0).ToList();
        if (ccsBindings.Count > 0 && ccs.Availability == CcsAvailability.Disabled)
        {
            findings.Add(new HealthFinding
            {
                Severity = "Critical",
                Category = "CCS disabled",
                Target = "Central Certificate Store",
                Message = $"{ccsBindings.Count} binding(s) use CCS, but the Central Certificate Store is disabled.",
                ActionLabel = "Configure / enable CCS…",
                ActionKind = FindingActionKind.ConfigureCcs
            });
        }

        if (ccsRows is not null)
        {
            foreach (var r in ccsRows.Where(x => !x.Ok))
            {
                findings.Add(new HealthFinding
                {
                    Severity = "Critical",
                    Category = "CCS store mismatch",
                    Target = $"{r.SiteName} ({r.BindingInformation})",
                    Message = $"CCS resolution issue for Site '{r.SiteName}' ({r.BindingInformation}): {r.Status}.",
                    ActionLabel = "Open CCS tab / fix store file",
                    ActionKind = FindingActionKind.FixCcsStoreFile,
                    SiteName = r.SiteName,
                    BindingInformation = r.BindingInformation,
                    HostName = r.HostName
                });
            }
        }

        // 6. Duplicate Site/Binding/Host conflicts
        var dupHostPorts = bindings
            .Where(b => !string.IsNullOrWhiteSpace(b.HostName))
            .GroupBy(b => $"{b.HostName.Trim().ToLowerInvariant()}:{b.Port}", StringComparer.OrdinalIgnoreCase)
            .Where(g => g.Count() > 1);

        foreach (var group in dupHostPorts)
        {
            var first = group.First();
            findings.Add(new HealthFinding
            {
                Severity = "Warning",
                Category = "Duplicate host:port",
                Target = group.Key,
                Message = $"Duplicate host:port '{group.Key}' across sites: {string.Join(", ", group.Select(b => b.SiteName))}.",
                ActionLabel = "Inspect binding",
                ActionKind = FindingActionKind.InspectBinding,
                SiteName = first.SiteName,
                BindingInformation = first.BindingInformation,
                HostName = first.HostName
            });
        }

        // 7. HTTP.sys mismatches (skipping IIS Express dev ports when no IIS mismatch exists—still report drift/orphans)
        if (httpSys.Succeeded)
        {
            var reconciled = SslMappingReconciler.Reconcile(bindings, httpSys, iisInventoryAvailable: true);
            foreach (var issue in reconciled.Where(SslMappingReconciler.IsIssue))
            {
                var isOrphan = issue.IisBinding.StartsWith('(');
                findings.Add(new HealthFinding
                {
                    Severity = isOrphan ? "Info" : "Critical",
                    Category = isOrphan ? "HTTP.sys orphan" : "HTTP.sys drift",
                    Target = issue.Endpoint,
                    Message = $"HTTP.sys [{issue.Endpoint}] ({issue.IisBinding}): {issue.Status}",
                    ActionLabel = isOrphan ? "Remove orphan mapping…" : "Sync HTTP.sys to IIS…",
                    ActionKind = isOrphan ? FindingActionKind.RemoveOrphanMapping : FindingActionKind.SyncHttpSys,
                    EndpointKey = issue.Endpoint
                });
            }
        }

        // 8. Live TLS probe failures / mismatches (present after Verify TLS runs)
        foreach (var b in bindings)
        {
            if (string.IsNullOrWhiteSpace(b.LiveTls))
                continue;

            if (b.LiveTlsHostMatch.StartsWith("MISMATCH", StringComparison.OrdinalIgnoreCase))
            {
                findings.Add(new HealthFinding
                {
                    Severity = "Critical",
                    Category = "Live TLS host mismatch",
                    Target = $"{b.SiteName} ({b.BindingInformation})",
                    Message = $"Live TLS host mismatch for Site '{b.SiteName}' ({b.BindingInformation}): {b.LiveTlsHostMatch}.",
                    ActionLabel = (b.SslFlags & 2) == 0 ? "Assign compatible certificate…" : "Inspect binding",
                    ActionKind = (b.SslFlags & 2) == 0 ? FindingActionKind.AssignCertificate : FindingActionKind.InspectBinding,
                    SiteName = b.SiteName,
                    BindingInformation = b.BindingInformation,
                    HostName = b.HostName
                });
            }
            else if (b.LiveTls.StartsWith("Failed", StringComparison.OrdinalIgnoreCase) ||
                     b.LiveTls.StartsWith("Expired", StringComparison.OrdinalIgnoreCase))
            {
                findings.Add(new HealthFinding
                {
                    Severity = "Critical",
                    Category = "Live TLS failure",
                    Target = $"{b.SiteName} ({b.BindingInformation})",
                    Message = $"Live TLS probe issue for Site '{b.SiteName}' ({b.BindingInformation}): {b.LiveTls}.",
                    ActionLabel = "Probe / Inspect binding",
                    ActionKind = FindingActionKind.InspectBinding,
                    SiteName = b.SiteName,
                    BindingInformation = b.BindingInformation,
                    HostName = b.HostName
                });
            }
        }

        return findings;
    }


    /// <summary>
    /// Returns the other HTTPS bindings that will actually receive a certificate assigned to this
    /// binding. A binding without SNI serves one certificate for its whole IP:port endpoint, so any
    /// other non-SNI, non-CCS binding on that endpoint shares it. SNI and CCS bindings resolve their
    /// own certificate and are therefore not affected.
    /// </summary>
    public static IReadOnlyList<BindingRecord> GetBindingsSharingEndpoint(
        IReadOnlyList<BindingRecord> all,
        BindingRecord target)
    {
        // Only an IP-based binding has an endpoint-wide certificate; bits 1 and 2 are SNI and CCS.
        if ((target.SslFlags & 3) != 0)
            return Array.Empty<BindingRecord>();

        return all
            .Where(b => (b.SslFlags & 3) == 0)
            .Where(b => b.Port == target.Port)
            .Where(b => SharesMappingKey(b.IpAddress, target.IpAddress))
            .Where(b => !SameBinding(b, target))
            .GroupBy(b => $"{b.SiteId}|{b.BindingInformation}", StringComparer.OrdinalIgnoreCase)
            .Select(group => group.First())
            .OrderBy(b => b.SiteName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(b => b.HostName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public static bool IsWildcardAddress(string ip) =>
        HttpSysSslMapping.NormalizeIp(ip) is "0.0.0.0" or "[::]";

    private static bool SameBinding(BindingRecord binding, BindingRecord target) =>
        binding.SiteId == target.SiteId &&
        string.Equals(binding.BindingInformation, target.BindingInformation, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Two bindings share one HTTP.sys certificate only when they resolve to the same mapping key.
    /// A wildcard binding (<c>0.0.0.0:port</c>) and a specific-address binding on that port are
    /// separate mappings — HTTP.sys prefers the exact address — so they are not treated as shared.
    /// </summary>
    private static bool SharesMappingKey(string left, string right) =>
        string.Equals(
            HttpSysSslMapping.NormalizeIp(left),
            HttpSysSslMapping.NormalizeIp(right),
            StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Reads the HTTP.sys SSL mapping that a binding depends on, so a backup can record the full
    /// previous state. A failed read returns null and never blocks the change.
    /// </summary>
    public static HttpSysSslMapping? CapturePreviousMapping(BindingRecord selected)
    {
        try
        {
            var key = SslMappingReconciler.ExpectedKey(selected);
            return new HttpSysService().GetSslMappings().Mappings
                .FirstOrDefault(m => string.Equals(m.Key, key, StringComparison.OrdinalIgnoreCase));
        }
        catch
        {
            // Mapping discovery is optional here: it must never block an assignment or mode change.
            return null;
        }
    }

    private static string RestorePersistedFlagsAndAssociation(
        BindingRecord selected,
        int previousFlags,
        byte[]? previousHash,
        string previousStore,
        int targetFlags)
    {
        try
        {
            using var manager = new ServerManager();
            var site = manager.Sites.FirstOrDefault(s => s.Id == selected.SiteId && s.Name == selected.SiteName);
            var binding = site?.Bindings.FirstOrDefault(b =>
                string.Equals(b.Protocol, "https", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(b.BindingInformation, selected.BindingInformation, StringComparison.OrdinalIgnoreCase));

            if (binding is null || (int)binding.SslFlags != targetFlags)
                return "";

            binding.SslFlags = (SslFlags)previousFlags;
            binding.CertificateHash = previousHash;
            binding.CertificateStoreName = string.IsNullOrWhiteSpace(previousStore) ? null : previousStore;
            manager.CommitChanges();
            return "The previous SSL flags and certificate association were restored.";
        }
        catch (Exception restoreError)
        {
            return $"The previous SSL flags could not be restored automatically ({restoreError.Message}); use Backups & Rollback.";
        }
    }

    /// <summary>
    /// Checks whether a failed commit still persisted the new certificate and, when it did, puts the
    /// previous association back with a second commit. Returns what happened, or an empty string
    /// when nothing was persisted and the failure can be reported unchanged.
    /// </summary>
    private static string RestorePersistedAssociation(
        BindingRecord selected,
        byte[]? previousHash,
        string previousStore,
        byte[] assignedHash)
    {
        try
        {
            using var manager = new ServerManager();

            var site = manager.Sites.FirstOrDefault(s =>
                s.Id == selected.SiteId && s.Name == selected.SiteName);

            var binding = site?.Bindings.FirstOrDefault(b =>
                string.Equals(b.Protocol, "https", StringComparison.OrdinalIgnoreCase) &&
                string.Equals(b.BindingInformation, selected.BindingInformation,
                    StringComparison.OrdinalIgnoreCase));

            if (binding?.CertificateHash is not { Length: > 0 } persisted ||
                !persisted.SequenceEqual(assignedHash))
            {
                return "";
            }

            if (previousHash is not { Length: > 0 })
            {
                return "The new certificate is persisted on this binding and the backup recorded no " +
                       "previous certificate; use Backups & Rollback to review it.";
            }

            binding.CertificateHash = previousHash;
            binding.CertificateStoreName = previousStore;
            manager.CommitChanges();

            return "The previous certificate association was restored.";
        }
        catch (Exception restoreError)
        {
            return $"The previous certificate could not be restored automatically ({restoreError.Message}); " +
                   "use Backups & Rollback.";
        }
    }

    public static X509Certificate2? FindCertificate(string thumbprint, string storeName)
    {
        using var store = new X509Store(storeName, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadOnly);
        return store.Certificates.Cast<X509Certificate2>()
            .FirstOrDefault(c => Normalize(c.Thumbprint) == Normalize(thumbprint));
    }

    private static string ResolvePoolIdentity(ApplicationPool? pool, string poolName)
    {
        if (pool is null)
            return string.IsNullOrWhiteSpace(poolName) ? "" : $"IIS AppPool\\{poolName}";

        return pool.ProcessModel.IdentityType switch
        {
            ProcessModelIdentityType.ApplicationPoolIdentity => $"IIS AppPool\\{pool.Name}",
            ProcessModelIdentityType.NetworkService => @"NT AUTHORITY\NETWORK SERVICE",
            ProcessModelIdentityType.LocalService => @"NT AUTHORITY\LOCAL SERVICE",
            ProcessModelIdentityType.LocalSystem => @"NT AUTHORITY\SYSTEM",
            ProcessModelIdentityType.SpecificUser => (pool.ProcessModel.UserName ?? "").Trim(),
            _ => $"IIS AppPool\\{pool.Name}"
        };
    }

    internal static bool CertificateHasOcspUrl(X509Certificate2? cert)
    {
        if (cert is null) return false;
        var aia = cert.Extensions.Cast<X509Extension>().FirstOrDefault(e => e.Oid?.Value == "1.3.6.1.5.5.7.1.1");
        if (aia is null) return false;

        var formatted = aia.Format(multiLine: false) ?? "";
        if (formatted.Contains("1.3.6.1.5.5.7.48.1", StringComparison.OrdinalIgnoreCase) ||
            formatted.Contains("OCSP", StringComparison.OrdinalIgnoreCase))
            return true;

        var ascii = System.Text.Encoding.ASCII.GetString(aia.RawData);
        return ascii.Contains("ocsp", StringComparison.OrdinalIgnoreCase);
    }

    private static (string Subject, string Expiry, string Status, string MismatchDetail, bool HasOcspUrl) ResolveCertificate(
        string thumbprint,
        string storeName,
        string hostName,
        int renewalWindowDays,
        Dictionary<string, X509Store> openStores)
    {
        if (string.IsNullOrWhiteSpace(thumbprint))
            return ("(not reported by IIS binding)", "", "Check HTTP.sys / CCS mapping", "", false);

        if (!openStores.TryGetValue(storeName, out var store))
        {
            store = new X509Store(storeName, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadOnly);
            openStores[storeName] = store;
        }

        var normalized = Normalize(thumbprint);
        X509Certificate2? cert = null;
        foreach (var candidate in store.Certificates)
        {
            if (Normalize(candidate.Thumbprint) == normalized)
            {
                cert = candidate;
                break;
            }
            candidate.Dispose();
        }

        using (cert)
        {
            var eval = EvaluateCertificate(cert, hostName, renewalWindowDays);
            return (eval.Subject, eval.Expiry, eval.Status, eval.MismatchDetail, CertificateHasOcspUrl(cert));
        }
    }

    public static bool IsBindingCritical(BindingRecord b) =>
        b.CertificateStatus.Contains("Expired", StringComparison.OrdinalIgnoreCase) ||
        b.CertificateStatus.Contains("Missing", StringComparison.OrdinalIgnoreCase) ||
        b.CertificateStatus.Contains("Host mismatch", StringComparison.OrdinalIgnoreCase) ||
        b.CertificateStatus.Contains("No private key", StringComparison.OrdinalIgnoreCase) ||
        b.LiveTls.StartsWith("Failed", StringComparison.OrdinalIgnoreCase) ||
        b.LiveTls.StartsWith("Expired", StringComparison.OrdinalIgnoreCase) ||
        b.LiveTls.StartsWith("Host name mismatch", StringComparison.OrdinalIgnoreCase);

    public static bool IsBindingWarning(BindingRecord b) =>
        !IsBindingCritical(b) &&
        (b.CertificateStatus.Contains("Expires within", StringComparison.OrdinalIgnoreCase) ||
         b.LiveTls.StartsWith("Chain problem", StringComparison.OrdinalIgnoreCase) ||
         b.LiveTls.Contains("[stale", StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Evaluates a bound certificate's validity window, private key availability, and DNS SAN/CN
    /// coverage for <paramref name="hostName"/> so domain/subdomain mismatches surface immediately.
    /// </summary>
    public static (string Subject, string Expiry, string Status, string MismatchDetail) EvaluateCertificate(
        X509Certificate2? cert,
        string hostName,
        int renewalWindowDays = 30)
    {
        if (cert is null)
            return ("(certificate not found in selected store)", "", "Missing from store", "");

        var window = Math.Clamp(renewalWindowDays, 1, 365);
        var parts = new List<string>();
        var baseStatus = cert.NotAfter < DateTime.Now ? "Expired" :
            cert.NotAfter < DateTime.Now.AddDays(window) ? $"Expires within {window} days" : "";
        if (baseStatus.Length > 0)
            parts.Add(baseStatus);

        if (!cert.HasPrivateKey)
            parts.Add("No private key");

        var mismatchDetail = "";
        if (!string.IsNullOrWhiteSpace(hostName) && !CertificateService.CoversHost(cert, hostName))
        {
            parts.Add("Host mismatch");
            var covered = CertificateService.GetDnsNames(cert).ToList();
            if (covered.Count == 0 && cert.GetNameInfo(X509NameType.DnsName, false) is { Length: > 0 } cn)
                covered.Add(cn);
            mismatchDetail = covered.Count > 0
                ? $"Bound cert covers: {string.Join(", ", covered)}"
                : $"Bound cert has no DNS SAN or CN covering '{hostName}'";
        }

        var status = parts.Count == 0 ? "Present" : string.Join("; ", parts);
        return (cert.Subject, cert.NotAfter.ToString("yyyy-MM-dd"), status, mismatchDetail);
    }

    public static string Normalize(string value) => new(value.Where(char.IsLetterOrDigit).Select(char.ToUpperInvariant).ToArray());
}
