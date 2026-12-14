using System.Diagnostics;
using System.Text.Json;
using System.Text.RegularExpressions;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

/// <summary>
/// Audits IIS HTTPS bindings and CCS availability across local and remote Windows servers over
/// WinRM (PowerShell Invoke-Command) and flags cross-node certificate/mode drift.
/// </summary>
public sealed partial class FarmInventoryService
{
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    [GeneratedRegex(@"^[A-Za-z0-9.\-:]+$")]
    private static partial Regex SafeHostRegex();

    private sealed class RemoteBindingDto
    {
        public string SiteName { get; set; } = "";
        public string BindingInformation { get; set; } = "";
        public string HostName { get; set; } = "";
        public int SslFlags { get; set; }
        public string Thumbprint { get; set; } = "";
        public string Expiry { get; set; } = "";
        public string Status { get; set; } = "";
        public string CcsStatus { get; set; } = "";
    }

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

        return await QueryRemoteWinRmAsync(server, windowDays, cancellationToken);
    }

    internal static bool IsValidHostTarget(string server) =>
        !string.IsNullOrWhiteSpace(server) &&
        SafeHostRegex().IsMatch(server) &&
        Uri.CheckHostName(server) != UriHostNameType.Unknown;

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

    private static async Task<(IReadOnlyList<FarmBindingRow> Rows, string Error)> QueryRemoteWinRmAsync(
        string server,
        int windowDays,
        CancellationToken cancellationToken)
    {
        var remoteScript = $$"""
            $ErrorActionPreference = 'Stop'
            Invoke-Command -ComputerName '{{server}}' -ArgumentList {{windowDays}} -ScriptBlock {
                param($winDays)
                Import-Module WebAdministration -ErrorAction Stop
                $ccs = 'Disabled'
                try {
                    $prov = Get-IISCentralCertProvider -ErrorAction Stop
                    if ($prov.Enabled) { $ccs = 'Enabled' }
                } catch { $ccs = 'Unavailable' }

                $now = Get-Date
                $warn = $now.AddDays($winDays)
                $out = @()
                foreach ($site in Get-Website) {
                    foreach ($b in $site.Bindings.Collection) {
                        if ($b.protocol -ne 'https') { continue }
                        $parts = $b.bindingInformation
                        $last = $parts.LastIndexOf(':')
                        $hostName = if ($last -ge 0) { $parts.Substring($last + 1) } else { '' }
                        $thumb = if ($b.certificateHash) { ([System.BitConverter]::ToString($b.certificateHash)).Replace('-', '') } else { '' }
                        $store = if ($b.certificateStoreName) { $b.certificateStoreName } else { 'My' }
                        $exp = ''
                        $st = if ($thumb -eq '') { 'Check HTTP.sys / CCS' } else { 'Missing' }
                        if ($thumb -ne '') {
                            $cert = Get-ChildItem "Cert:\LocalMachine\$store" -ErrorAction SilentlyContinue | Where-Object { $_.Thumbprint -eq $thumb } | Select-Object -First 1
                            if ($cert) {
                                $exp = $cert.NotAfter.ToString('yyyy-MM-dd')
                                $st = if ($cert.NotAfter -lt $now) { 'Expired' } elseif ($cert.NotAfter -lt $warn) { "Expires within $winDays days" } else { 'Present' }
                                if (-not $cert.HasPrivateKey) { $st += '; No private key' }
                            }
                        }
                        $out += [PSCustomObject]@{
                            SiteName = $site.Name
                            BindingInformation = $parts
                            HostName = $hostName
                            SslFlags = [int]$b.sslFlags
                            Thumbprint = $thumb
                            Expiry = $exp
                            Status = $st
                            CcsStatus = $ccs
                        }
                    }
                }
                ConvertTo-Json -InputObject @($out) -Depth 3 -Compress
            }
            """;

        var psi = new ProcessStartInfo("powershell.exe")
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        psi.ArgumentList.Add("-NoProfile");
        psi.ArgumentList.Add("-NonInteractive");
        psi.ArgumentList.Add("-Command");
        psi.ArgumentList.Add(remoteScript);

        try
        {
            using var proc = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start powershell.exe.");
            var stdoutTask = proc.StandardOutput.ReadToEndAsync(cancellationToken);
            var stderrTask = proc.StandardError.ReadToEndAsync(cancellationToken);

            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(TimeSpan.FromSeconds(30));
            await proc.WaitForExitAsync(cts.Token);

            var stdout = (await stdoutTask).Trim();
            var stderr = (await stderrTask).Trim();

            if (proc.ExitCode != 0)
            {
                var err = $"{server}: WinRM query failed (exit {proc.ExitCode}): {stderr}".Trim();
                return ([ErrorRow(server, string.IsNullOrWhiteSpace(stderr) ? $"Exit {proc.ExitCode}" : stderr)], err);
            }

            if (string.IsNullOrWhiteSpace(stdout) || stdout.Equals("null", StringComparison.OrdinalIgnoreCase))
                return (Array.Empty<FarmBindingRow>(), "");

            var dtos = JsonSerializer.Deserialize<List<RemoteBindingDto>>(stdout, JsonOptions) ?? new List<RemoteBindingDto>();
            var list = dtos.Select(d => new FarmBindingRow
            {
                ServerName = server,
                SiteName = d.SiteName,
                BindingInformation = d.BindingInformation,
                HostName = d.HostName,
                SslMode = (d.SslFlags & 2) != 0 ? ((d.SslFlags & 1) != 0 ? "CCS + SNI" : "CCS") : ((d.SslFlags & 1) != 0 ? "SNI" : "IP-based / no SNI"),
                CertificateThumbprint = d.Thumbprint,
                CertificateExpiry = d.Expiry,
                CertificateStatus = d.Status,
                CcsStatus = d.CcsStatus
            }).ToList();

            return (list, "");
        }
        catch (Exception ex)
        {
            var err = $"{server}: {ex.Message}";
            return ([ErrorRow(server, ex.Message)], err);
        }
    }

    private static FarmBindingRow ErrorRow(string server, string message) => new()
    {
        ServerName = server,
        SiteName = "(connection/discovery error)",
        CertificateStatus = $"Query failed: {message}"
    };

    private static bool IsLocalServer(string server) =>
        server is "." or "localhost" or "127.0.0.1" ||
        string.Equals(server, Environment.MachineName, StringComparison.OrdinalIgnoreCase);

    private static string ExtractPort(string bindingInfo)
    {
        var last = bindingInfo.LastIndexOf(':');
        if (last <= 0) return "443";
        var prev = bindingInfo.LastIndexOf(':', last - 1);
        return prev >= 0 ? bindingInfo[(prev + 1)..last] : "443";
    }
}
