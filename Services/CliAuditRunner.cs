using System.Net.Http;
using System.Runtime.InteropServices;
using System.Text.Json;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

/// <summary>
/// Runs headless inventory, optional live TLS/protocol checks, and HTML/CSV/JSON exports for
/// scheduled Task Scheduler audits (--audit) returning deterministic automation exit codes.
/// Exit codes: 0 = healthy, 2 = findings/compliance failures, 3 = discovery/runtime failure.
/// </summary>
public static class CliAuditRunner
{
    [DllImport("kernel32.dll")]
    private static extern bool AttachConsole(int dwProcessId);

    private static readonly JsonSerializerOptions JsonIndented = new() { WriteIndented = true };

    public static bool ShouldHandle(string[] args) =>
        args.Any(a => a.Equals("--audit", StringComparison.OrdinalIgnoreCase) ||
                      a.Equals("--renew-acme", StringComparison.OrdinalIgnoreCase) ||
                      a.Equals("--renew-handoff", StringComparison.OrdinalIgnoreCase) ||
                      a.Equals("--create-codesign-cert", StringComparison.OrdinalIgnoreCase) ||
                      a.Equals("--lab-reset", StringComparison.OrdinalIgnoreCase) ||
                      a.Equals("--help", StringComparison.OrdinalIgnoreCase) ||
                      a.Equals("-h", StringComparison.OrdinalIgnoreCase));

    public static int Run(string[] args)
    {
        if (!Console.IsOutputRedirected && !Console.IsErrorRedirected)
            AttachConsole(-1);

        if (args.Any(a => a.Equals("--help", StringComparison.OrdinalIgnoreCase) || a.Equals("-h", StringComparison.OrdinalIgnoreCase)))
        {
            PrintUsage();
            return 0;
        }

        if (args.Any(a => a.Equals("--create-codesign-cert", StringComparison.OrdinalIgnoreCase)))
            return RunCreateCodeSignCert(args);

        if (args.Any(a => a.Equals("--lab-reset", StringComparison.OrdinalIgnoreCase)))
            return RunLabReset();

        var runTls = args.Any(a => a.Equals("--tls", StringComparison.OrdinalIgnoreCase));
        var runProtocolAudit = args.Any(a => a.Equals("--tls-audit", StringComparison.OrdinalIgnoreCase));
        var renewAcme = args.Any(a => a.Equals("--renew-acme", StringComparison.OrdinalIgnoreCase));
        var renewHandoff = args.Any(a => a.Equals("--renew-handoff", StringComparison.OrdinalIgnoreCase));
        var webhookDigest = args.Any(a => a.Equals("--webhook-digest", StringComparison.OrdinalIgnoreCase));
        var failOnWarn = args.Any(a => a.Equals("--fail-on-warn", StringComparison.OrdinalIgnoreCase));
        var jsonStdout = args.Any(a => a.Equals("--json", StringComparison.OrdinalIgnoreCase));
        var exportPath = GetFlagValue(args, "--export");
        var exportDir = GetFlagValue(args, "--export-dir");
        var exportKeepDays = int.TryParse(GetFlagValue(args, "--export-keep"), out var parsedKeep) ? Math.Clamp(parsedKeep, 1, 3650) : 30;
        var farmArg = GetFlagValue(args, "--farm");
        var webhook = GetFlagValue(args, "--webhook");
        var windowOverride = int.TryParse(GetFlagValue(args, "--window"), out var parsedWin) ? parsedWin : (int?)null;

        var settingsLoad = new AppSettingsService().Load();
        var settings = settingsLoad.Settings;
        var dataWarnings = new List<string>();
        if (!settingsLoad.Succeeded)
        {
            dataWarnings.Add(settingsLoad.Error);
            Console.Error.WriteLine($"WARNING: {settingsLoad.Error}");
        }

        try
        {
            var backupService = new BackupService(settings.BackupFolder);
            _ = backupService.GetBackups(out var bindingBackupWarnings);
            dataWarnings.AddRange(bindingBackupWarnings);
            _ = backupService.GetCcsSnapshots(out var ccsSnapshotWarnings);
            dataWarnings.AddRange(ccsSnapshotWarnings);
            _ = backupService.GetCcsFileBackups(out var ccsFileBackupWarnings);
            dataWarnings.AddRange(ccsFileBackupWarnings);
        }
        catch (Exception ex)
        {
            dataWarnings.Add($"Backup inventory could not be read: {ex.Message}");
        }

        if (windowOverride is { } w)
            settings = (settings with { RenewalWindowDays = w }).Normalized();

        if (!jsonStdout)
            Console.WriteLine($"{AppInfo.ProductName} V{AppInfo.Version} — CLI Audit ({Environment.MachineName} at {DateTime.Now:yyyy-MM-dd HH:mm:ss})");

        IReadOnlyList<BindingRecord> bindings;
        var iisService = new IisService();
        try
        {
            bindings = iisService.GetHttpsBindings(settings.RenewalWindowDays);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"ERROR: IIS discovery failed (ensure Administrator / IIS rights): {ex.Message}");
            return 3;
        }

        var acmeFindings = new List<HealthFinding>();
        if (renewAcme)
        {
            var backupSvc = new BackupService(settings.BackupFolder);
            var acmeRes = AcmeClientService.RenewDueEntriesAsync(
                iisService,
                backupSvc,
                bindings,
                settings.RenewalWindowDays,
                msg => { if (!jsonStdout) Console.WriteLine(msg); }).GetAwaiter().GetResult();

            if (!jsonStdout && acmeRes.CheckedCount > 0)
                Console.WriteLine($"ACME auto-renewal: {acmeRes.RenewedCount} renewed, {acmeRes.FailedCount} failed.");

            foreach (var msg in acmeRes.Messages)
            {
                if (!jsonStdout)
                    Console.WriteLine($"  {msg}");
                if (msg.StartsWith("FAILED", StringComparison.OrdinalIgnoreCase))
                {
                    acmeFindings.Add(new HealthFinding
                    {
                        Severity = "Critical",
                        Category = "ACME auto-renewal failed",
                        Target = "Let's Encrypt",
                        Message = msg
                    });
                }
            }

            if (acmeRes.RenewedCount > 0)
                bindings = iisService.GetHttpsBindings(settings.RenewalWindowDays);
        }

        IReadOnlyList<PlainHttpBinding> plainHttp;
        try
        {
            plainHttp = new IisService().GetPlainHttpBindings();
        }
        catch (Exception ex)
        {
            plainHttp = Array.Empty<PlainHttpBinding>();
            dataWarnings.Add($"Plain HTTP binding discovery failed: {ex.Message}");
        }

        IReadOnlyList<CertificateRecord> certs = Array.Empty<CertificateRecord>();
        try { certs = new CertificateService().GetMachineCertificates(); }
        catch (Exception ex)
        {
            dataWarnings.Add($"Certificate inventory failed: {ex.Message}");
        }

        var httpSys = new HttpSysService().GetSslMappings();
        if (!httpSys.Succeeded)
            dataWarnings.Add($"HTTP.sys mapping discovery failed: {httpSys.Error}");
        dataWarnings.AddRange(httpSys.Warnings.Select(warning => $"HTTP.sys discovery warning: {warning}"));

        var ccsSvc = new CcsService();
        var ccs = ccsSvc.ReadState();
        dataWarnings.AddRange(ccs.Warnings.Select(warning => $"CCS discovery warning: {warning}"));
        IReadOnlyList<CcsCertificateFile> ccsFiles = Array.Empty<CcsCertificateFile>();
        if (ccs.StoreReadable)
        {
            ccsFiles = ccsSvc.ReadStoreFiles(ccs.StorePath, out var storeFilesError);
            if (storeFilesError.Length > 0)
                dataWarnings.Add(storeFilesError);
        }
        var ccsRows = ccsSvc.ResolveBindings(bindings, ccsFiles, ccs);
        var handoff = new RenewalHandoffService().Read(settings.HandoffFolder);
        var probe = new TlsProbeService();

        if (runTls && bindings.Count > 0)
        {
            foreach (var b in bindings)
            {
                var r = probe.ProbeAsync(b).GetAwaiter().GetResult();
                b.LiveTlsProbedAt = DateTime.Now;
                b.LiveTlsThumbprint = r.ServedThumbprint;
                b.LiveTlsVersion = r.TlsVersion;
                b.LiveTlsIssuer = r.ServedIssuer;
                b.LiveTls = r.Succeeded ? $"{r.Status} ({r.TlsVersion})" : $"Failed — {r.Error}";
                b.LiveTlsServed = r.Succeeded ? r.ServedDisplay : "";
                b.LiveTlsHostMatch = r.Succeeded ? r.HostNameMatch : "";
                b.LiveTlsChainStatus = r.Succeeded ? r.ChainStatus : "";
                b.LiveTlsExpiry = r.Succeeded ? r.Expiry : "";
            }
        }

        var detailedFindings = IisService.AnalyzeDetailedHealth(bindings, httpSys, ccs, ccsRows).ToList();
        detailedFindings.AddRange(acmeFindings);
        detailedFindings.AddRange(HttpsCoverageService.Analyze(bindings, plainHttp));
        if (TlsHardeningService.Audit(new WindowsRegistryStore()) is { } hardeningFinding)
            detailedFindings.Add(hardeningFinding);

        var patchResult = new IisPatchService().Check();
        if (patchResult.NeedsPatch)
        {
            var missing = patchResult.Items
                .Where(item => item.State == IisPatchState.MissingPatch)
                .Select(item => string.IsNullOrEmpty(item.CvssScore) ? item.Cve : $"{item.Cve} (CVSS {item.CvssScore})");
            detailedFindings.Add(new HealthFinding
            {
                Severity = "Critical",
                Category = "Missing IIS security patch",
                Target = "IIS on this server",
                Message = $"{patchResult.Headline} Missing: {string.Join(", ", missing)}."
            });
        }
        else if (patchResult.NeedsRestart)
        {
            detailedFindings.Add(new HealthFinding
            {
                Severity = "Warning",
                Category = "Restart needed for IIS security update",
                Target = "Windows",
                Message = patchResult.Headline
            });
        }
        detailedFindings.AddRange(dataWarnings.Select(warning => new HealthFinding
        {
            Severity = "Warning",
            Category = "Incomplete inventory",
            Target = "Application data",
            Message = warning
        }));

        if (runProtocolAudit && bindings.Count > 0)
        {
            foreach (var b in bindings)
            {
                var audit = probe.AuditProtocolsAndCiphersAsync(b).GetAwaiter().GetResult();
                if (audit.HasDeprecatedProtocols || audit.HasWeakCiphers)
                {
                    detailedFindings.Add(new HealthFinding
                    {
                        Severity = "Critical",
                        Category = "Weak TLS protocol/cipher",
                        Target = audit.Target,
                        Message = $"Weak TLS configuration on '{b.SiteName}' ({b.BindingInformation}): {audit.Summary}"
                    });
                }
            }
        }

        var renewals = RenewalService.Build(bindings, ccsRows, ccsFiles, DateTime.Now, settings.RenewalWindowDays, handoff);
        if (renewHandoff)
        {
            var backupSvc = new BackupService(settings.BackupFolder);
            var (appliedCount, failedCount, handoffMsgs) = RenewalHandoffService.ApplyDueHandoffRenewals(
                settings.HandoffFolder,
                ccs,
                bindings,
                renewals,
                backupSvc,
                msg => { if (!jsonStdout) Console.WriteLine(msg); });

            foreach (var hm in handoffMsgs)
            {
                if (!jsonStdout) Console.WriteLine($"  {hm}");
                if (hm.StartsWith("FAILED", StringComparison.OrdinalIgnoreCase))
                {
                    detailedFindings.Add(new HealthFinding
                    {
                        Severity = "Critical",
                        Category = "Handoff PFX renewal failed",
                        Target = settings.HandoffFolder,
                        Message = hm
                    });
                }
            }
            if (appliedCount > 0)
            {
                bindings = iisService.GetHttpsBindings(settings.RenewalWindowDays);
                renewals = RenewalService.Build(bindings, ccsRows, ccsFiles, DateTime.Now, settings.RenewalWindowDays, handoff);
            }
        }
        var mappings = SslMappingReconciler.Reconcile(bindings, httpSys, iisInventoryAvailable: true);
        var hygiene = CertificateHygieneService.Analyze(certs, bindings, httpSys, DateTime.Now);

        IReadOnlyList<FarmBindingRow> farmRows = Array.Empty<FarmBindingRow>();
        if (!string.IsNullOrWhiteSpace(farmArg))
        {
            var servers = FarmInventoryService.ParseServerList(farmArg);
            if (servers.Count > 0)
            {
                var (auditedFarmRows, farmErrors) = new FarmInventoryService()
                    .AuditServersAsync(servers, settings.RenewalWindowDays)
                    .GetAwaiter()
                    .GetResult();
                farmRows = auditedFarmRows;
                foreach (var err in farmErrors)
                {
                    detailedFindings.Add(new HealthFinding
                    {
                        Severity = "Warning",
                        Category = "Farm query error",
                        Target = "Multi-server farm",
                        Message = err
                    });
                }
                foreach (var drift in farmRows.Where(r => r.Consistency.StartsWith("DRIFT", StringComparison.OrdinalIgnoreCase)))
                {
                    detailedFindings.Add(new HealthFinding
                    {
                        Severity = "Critical",
                        Category = "Farm drift",
                        Target = $"{drift.ServerName}: {drift.SiteName} ({drift.BindingInformation})",
                        Message = $"{drift.ServerName} '{drift.SiteName}' ({drift.HostName}): {drift.Consistency}"
                    });
                }
            }
        }

        var findingStrings = detailedFindings.Select(f => $"[{f.Severity}] {f.Message}").ToList();
        var baselineCurrent = new BaselineCurrentState(bindings, plainHttp, httpSys.Mappings, ccs);

        if (!string.IsNullOrWhiteSpace(exportPath) || !string.IsNullOrWhiteSpace(exportDir))
        {
            var snap = new ReportExportService.SnapshotInput(
                DateTime.Now,
                Environment.MachineName,
                bindings,
                mappings,
                hygiene,
                ccs,
                ccsRows,
                ccsFiles,
                renewals,
                findingStrings);

            if (!string.IsNullOrWhiteSpace(exportPath))
            {
                var ext = Path.GetExtension(exportPath).ToLowerInvariant();
                if (ext == ".zip")
                {
                    var bundle = DiagnosticsBundleService.Export(exportPath, snap, settings, extraWarnings: dataWarnings);
                    if (!bundle.Ok)
                        Console.Error.WriteLine($"WARNING: Diagnostics bundle export failed: {bundle.Error}");
                }
                else if (ext == ".pdf")
                {
                    PdfReportService.Export(
                        exportPath,
                        PdfReportService.BuildFullInput(snap, detailedFindings, patchResult, null, null, baselineCurrent, farmRows));
                }
                else if (ext == ".json")
                {
                    ReportExportService.ExportJson(exportPath, snap);
                }
                else if (ext == ".csv")
                {
                    ReportExportService.ExportCsv(exportPath, snap);
                }
                else
                {
                    ReportExportService.ExportHtml(exportPath, snap);
                }

                if (!jsonStdout)
                    Console.WriteLine($"Exported audit report: {exportPath}");
            }

            if (!string.IsNullOrWhiteSpace(exportDir))
            {
                try
                {
                    var archived = ArchiveDailyPdfReport(
                        exportDir,
                        exportKeepDays,
                        snap,
                        detailedFindings,
                        patchResult,
                        baselineCurrent,
                        farmRows);
                    if (!jsonStdout)
                        Console.WriteLine($"Archived daily PDF report: {archived}");
                }
                catch (Exception ex)
                {
                    Console.Error.WriteLine($"WARNING: Daily PDF archive failed: {ex.Message}");
                }
            }
        }

        var dueRenewals = renewals.Count(r => r.Due == "Yes");
        var criticalCount = detailedFindings.Count(f => f.Severity.Equals("Critical", StringComparison.OrdinalIgnoreCase));
        var warnCount = detailedFindings.Count(f => f.Severity.Equals("Warning", StringComparison.OrdinalIgnoreCase));

        if (jsonStdout)
        {
            var payload = new
            {
                MachineName = Environment.MachineName,
                GeneratedLocal = DateTime.Now,
                RenewalWindowDays = settings.RenewalWindowDays,
                Summary = new
                {
                    Bindings = bindings.Count,
                    Certificates = certs.Count,
                    HttpSysMappings = httpSys.Mappings.Count,
                    Findings = detailedFindings.Count,
                    Critical = criticalCount,
                    Warnings = warnCount,
                    RenewalsDue = dueRenewals,
                    MissingIisPatches = patchResult.MissingCount
                },
                IisPatches = new
                {
                    patchResult.Headline,
                    patchResult.MissingCount,
                    MissingCves = patchResult.Items
                        .Where(i => i.State == IisPatchState.MissingPatch)
                        .Select(i => new { i.Cve, i.CvssDisplay, i.CvssScore })
                },
                Findings = detailedFindings,
                Renewals = renewals
            };
            Console.WriteLine(JsonSerializer.Serialize(payload, JsonIndented));
        }
        else
        {
            Console.WriteLine($"Bindings: {bindings.Count} | Certificates: {certs.Count} | HTTP.sys mappings: {httpSys.Mappings.Count}");
            Console.WriteLine($"Findings: {detailedFindings.Count} (Critical: {criticalCount}, Warning: {warnCount}) | Renewals due (<= {settings.RenewalWindowDays}d): {dueRenewals}");

            foreach (var f in detailedFindings)
                Console.WriteLine($"  [{f.Severity}] {f.Category}: {f.Message}");
        }

        if (!string.IsNullOrWhiteSpace(webhook))
        {
            var shouldSend = !webhookDigest || ShouldSendDigestWebhook(
                criticalCount, warnCount, patchResult.MissingCount, dueRenewals);

            if (shouldSend)
            {
                var sent = PostWebhookAsync(webhook, BuildWebhookPayload(
                    Environment.MachineName,
                    criticalCount,
                    warnCount,
                    dueRenewals,
                    patchResult.MissingCount,
                    detailedFindings)).GetAwaiter().GetResult();

                // Do not echo the URL: it often carries a token.
                Console.WriteLine(sent
                    ? "Notification posted."
                    : "WARNING: the notification was not accepted.");
            }
            else if (!jsonStdout)
            {
                Console.WriteLine("Smart digest webhook: skipped (status remains clean with no score drop).");
            }
        }

        if (criticalCount > 0 || (failOnWarn && (warnCount > 0 || dueRenewals > 0)))
            return 2;

        return 0;
    }

    public static object BuildWebhookPayload(
        string machineName,
        int critical,
        int warnings,
        int renewalsDue,
        int missingIisPatches,
        IReadOnlyList<HealthFinding> findings)
    {
        var state = critical > 0 || missingIisPatches > 0 ? "Action needed" : warnings > 0 ? "Attention" : "Healthy";
        var summaryText =
            $"[{state}] {AppInfo.ProductName} ({machineName}): {critical} urgent, {warnings} warning(s), " +
            $"{renewalsDue} renewal(s) due, {missingIisPatches} missing IIS patch(es).";

        if (findings.Count > 0)
        {
            var top = string.Join("; ", findings.Take(3).Select(f => $"{f.Category}: {f.Target}"));
            summaryText += $" Top items: {top}";
        }

        return new
        {
            title = $"{AppInfo.ProductName} Audit — {machineName}",
            text = summaryText,
            MachineName = machineName,
            GeneratedUtc = DateTime.UtcNow,
            Critical = critical,
            Warnings = warnings,
            RenewalsDue = renewalsDue,
            MissingIisPatches = missingIisPatches,
            Findings = findings.Select(f => new { f.Severity, f.Category, f.Target, f.Message })
        };
    }

    /// <summary>Posts the audit summary as JSON. Returns false when the endpoint did not accept it.</summary>
    public static async Task<bool> PostWebhookAsync(string url, object payload)
    {
        try
        {
            using var client = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
            using var content = new StringContent(JsonSerializer.Serialize(payload), System.Text.Encoding.UTF8, "application/json");
            using var response = await client.PostAsync(url, content);
            return response.IsSuccessStatusCode;
        }
        catch
        {
            return false;
        }
    }

    public sealed record DigestSnapshotState(int Critical, int Warnings, int MissingPatches, int DueRenewals);

    public static bool ShouldSendDigestWebhook(
        int critical,
        int warnings,
        int missingPatches,
        int dueRenewals,
        string? stateFilePath = null)
    {
        var path = stateFilePath ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "MICRON",
            "IIS-SSL-Manager",
            "last-webhook-digest.json");

        DigestSnapshotState? previous = null;
        try
        {
            if (File.Exists(path))
                previous = JsonSerializer.Deserialize<DigestSnapshotState>(File.ReadAllText(path));
        }
        catch
        {
            previous = null;
        }

        var current = new DigestSnapshotState(critical, warnings, missingPatches, dueRenewals);
        try
        {
            var dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);
            File.WriteAllText(path, JsonSerializer.Serialize(current));
        }
        catch
        {
            // Non-fatal if %ProgramData% is read-only.
        }

        if (critical > 0 || missingPatches > 0)
            return true;

        if (previous is null)
            return warnings > 0 || dueRenewals > 0;

        return warnings > previous.Warnings || dueRenewals > previous.DueRenewals;
    }

    public static string ArchiveDailyPdfReport(
        string folderPath,
        int keepDays,
        ReportExportService.SnapshotInput snap,
        IReadOnlyList<HealthFinding> detailedFindings,
        IisPatchCheckResult? patchResult,
        BaselineCurrentState? baselineCurrent = null,
        IReadOnlyList<FarmBindingRow>? farmRows = null)
    {
        var dir = Path.GetFullPath(folderPath.Trim());
        Directory.CreateDirectory(dir);
        var fileName = $"MicroIIS-Care-Audit-{snap.MachineName}-{DateTime.Now:yyyyMMdd-HHmmss}.pdf";
        var fullPath = Path.Combine(dir, fileName);

        PdfReportService.Export(
            fullPath,
            PdfReportService.BuildFullInput(snap, detailedFindings, patchResult, null, null, baselineCurrent, farmRows));

        if (keepDays > 0)
        {
            var cutoff = DateTime.UtcNow.AddDays(-keepDays);
            foreach (var oldFile in Directory.EnumerateFiles(dir, "MicroIIS-Care-Audit-*.pdf"))
            {
                try
                {
                    if (!string.Equals(oldFile, fullPath, StringComparison.OrdinalIgnoreCase) &&
                        File.GetLastWriteTimeUtc(oldFile) < cutoff)
                    {
                        File.Delete(oldFile);
                    }
                }
                catch
                {
                    // Best-effort retention cleanup.
                }
            }
        }

        return fullPath;
    }

    private static string? GetFlagValue(string[] args, string flag)
    {
        for (var i = 0; i < args.Length - 1; i++)
        {
            if (args[i].Equals(flag, StringComparison.OrdinalIgnoreCase))
                return args[i + 1];
        }
        return null;
    }

    private static void PrintUsage()
    {
        Console.WriteLine("""
            MicroIIS-Care — CLI Audit Mode

            Usage:
              MicroIIS-Care.exe --audit [options]

            Options:
              --audit           Run headless IIS/SSL audit without launching GUI.
              --renew-acme           Auto-renew managed Let's Encrypt certs inside renewal window.
              --renew-handoff        Auto-install verified vendor .pfx drops from Handoff folder (uses DPAPI vault password if set).
              --create-codesign-cert Create a self-signed internal/lab Code Signing certificate in C# (--cn, --org, --days, --cer, --pfx).
              --lab-reset            Remove MicronLab-* IIS sites, pools, and temp folders cleanly.
              --tls                  Probe live TLS (SNI) certificate on every HTTPS binding.
              --tls-audit            Audit TLS 1.0/1.1/1.2/1.3 & cipher strength per binding.
              --farm <servers>       Audit comma-separated servers in C# (Admin$/Registry/CryptoAPI).
              --webhook <url>        POST the audit summary as JSON to this URL.
              --webhook-digest       Notify only when critical issues/patches exist or warnings/score worsen.
              --export <path>        Write .pdf, .json, .csv, .html, or full diagnostics .zip bundle.
              --export-dir <folder>  Save timestamped daily PDF audit report into this folder.
              --export-keep <days>   Retain daily PDFs in --export-dir for N days (default 30).
              --window <days>   Override renewal warning window (1-365 days).
              --fail-on-warn    Return exit code 2 on Warnings or due renewals too.
              --json            Write structured JSON audit summary to stdout.
              --help, -h        Show this CLI usage summary.

            Exit Codes:
              0  Healthy (no critical issues; or warnings ignored without --fail-on-warn)
              2  Critical findings detected (or warnings/due renewals with --fail-on-warn)
              3  Discovery/runtime error (such as missing Administrator permissions)
            """);
    }

    private static int RunCreateCodeSignCert(string[] args)
    {
        var cn = GetFlagValue(args, "--cn") ?? "MicroIIS-Care Internal Code Signing";
        var org = GetFlagValue(args, "--org") ?? "";
        var algo = GetFlagValue(args, "--algo") ?? "RSA 3072";
        var days = int.TryParse(GetFlagValue(args, "--days"), out var parsedDays) ? parsedDays : 730;
        var cerPath = GetFlagValue(args, "--cer");
        var pfxPath = GetFlagValue(args, "--pfx");
        var pfxPassRaw = GetFlagValue(args, "--pfx-pass");
        var noInstall = args.Any(a => a.Equals("--no-install", StringComparison.OrdinalIgnoreCase));
        var installMachine = args.Any(a => a.Equals("--machine", StringComparison.OrdinalIgnoreCase));
        var exportable = args.Any(a => a.Equals("--exportable", StringComparison.OrdinalIgnoreCase));
        var overwrite = args.Any(a => a.Equals("--overwrite", StringComparison.OrdinalIgnoreCase));
        var jsonStdout = args.Any(a => a.Equals("--json", StringComparison.OrdinalIgnoreCase));

        System.Security.SecureString? pwd = null;
        if (!string.IsNullOrEmpty(pfxPassRaw))
        {
            pwd = new System.Security.SecureString();
            foreach (var ch in pfxPassRaw)
                pwd.AppendChar(ch);
            pwd.MakeReadOnly();
        }

        try
        {
            var service = new SelfSignedCertService();
            var result = service.CreateCodeSigning(new CodeSigningCertOptions(
                CommonName: cn,
                Organization: org,
                KeyAlgorithm: algo,
                ValidityDays: days,
                Exportable: exportable,
                InstallToCurrentUser: !noInstall && !installMachine,
                InstallToLocalMachine: installMachine,
                CerOutputPath: cerPath,
                PfxOutputPath: pfxPath,
                PfxPassword: pwd,
                Overwrite: overwrite));

            if (jsonStdout)
            {
                Console.WriteLine(JsonSerializer.Serialize(result, JsonIndented));
            }
            else if (result.Ok)
            {
                Console.WriteLine("OK=1");
                Console.WriteLine($"THUMBPRINT={result.Thumbprint}");
                Console.WriteLine($"SUBJECT={result.Subject}");
                Console.WriteLine($"NOT_BEFORE={result.NotBefore:yyyy-MM-dd}");
                Console.WriteLine($"NOT_AFTER={result.NotAfter:yyyy-MM-dd}");
                if (result.CerOutputPath.Length > 0)
                    Console.WriteLine($"CER_PATH={result.CerOutputPath}");
                if (result.PfxOutputPath.Length > 0)
                    Console.WriteLine($"PFX_PATH={result.PfxOutputPath}");
            }
            else
            {
                Console.Error.WriteLine($"ERROR: {result.Error}");
            }

            return result.Ok ? 0 : 1;
        }
        finally
        {
            pwd?.Dispose();
        }
    }

    private static int RunLabReset()
    {
        try
        {
            if (IisInstallationService.Check().Status != IisInstallationStatus.NotInstalled)
            {
                using var manager = new Microsoft.Web.Administration.ServerManager();
                var sites = manager.Sites.Where(s => s.Name.StartsWith("MicronLab-", StringComparison.OrdinalIgnoreCase)).ToList();
                foreach (var site in sites)
                {
                    Console.WriteLine($"Removing site {site.Name}");
                    manager.Sites.Remove(site);
                }

                var pools = manager.ApplicationPools.Where(p => p.Name.StartsWith("MicronLab-", StringComparison.OrdinalIgnoreCase)).ToList();
                foreach (var pool in pools)
                {
                    Console.WriteLine($"Removing application pool {pool.Name}");
                    manager.ApplicationPools.Remove(pool);
                }

                if (sites.Count > 0 || pools.Count > 0)
                    manager.CommitChanges();
            }

            foreach (var dir in Directory.GetDirectories(Path.GetTempPath(), "MicronLab-*"))
            {
                Console.WriteLine($"Removing folder {dir}");
                try { Directory.Delete(dir, recursive: true); } catch { }
            }

            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"ERROR during --lab-reset: {ex.Message}");
            return 1;
        }
    }
}
