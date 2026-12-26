using System.Globalization;
using System.IO.Compression;
using System.Text;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

/// <summary>
/// Pure C# vector PDF 1.4 report generator producing executive-grade compliance and troubleshooting
/// reports (current state, IIS CVE/CVSS patch status, problem details, and step-by-step fix guides)
/// without third-party NuGet dependencies, headless browsers, or PowerShell.
/// </summary>
public static class PdfReportService
{
    public sealed record PdfReportInput(
        ReportExportService.SnapshotInput Snapshot,
        IReadOnlyList<HealthFinding> DetailedFindings,
        IisPatchCheckResult? PatchResult = null,
        IReadOnlyList<CisBenchmarkItem>? CisItems = null,
        IReadOnlyList<PlainHttpEndpointRow>? CoverageRows = null,
        ScheduledAuditStatus? ScheduleStatus = null,
        IReadOnlyList<AcmeManagedEntry>? AcmeEntries = null,
        IReadOnlyList<JournalEntry>? JournalEntries = null,
        BaselineDriftReport? BaselineDiff = null,
        IReadOnlyList<FarmBindingRow>? FarmRows = null,
        TransportProtocolStatus? TransportStatus = null,
        string OrganizationName = "",
        string ReportFooterText = "");

    public static void Export(string path, ReportExportService.SnapshotInput snapshot) =>
        Export(path, BuildFullInput(snapshot, Array.Empty<HealthFinding>(), null, null, null));

    public static void ExportFarmReport(
        string path,
        ReportExportService.SnapshotInput snapshot,
        IReadOnlyList<FarmBindingRow> farmRows,
        IReadOnlyList<HealthFinding>? detailedFindings = null) =>
        Export(path, BuildFullInput(snapshot, detailedFindings ?? Array.Empty<HealthFinding>(), null, null, null, farmRows: farmRows));

    public static void Export(string path, PdfReportInput input)
    {
        var full = Path.GetFullPath(path.Trim());
        var dir = Path.GetDirectoryName(full);
        if (!string.IsNullOrWhiteSpace(dir))
            Directory.CreateDirectory(dir);

        var bytes = BuildPdfBytes(input);
        var temp = full + "." + Guid.NewGuid().ToString("N")[..8] + ".tmp";
        try
        {
            File.WriteAllBytes(temp, bytes);
            File.Move(temp, full, overwrite: true);
        }
        finally
        {
            if (File.Exists(temp))
                File.Delete(temp);
        }
    }

    public static PdfReportInput BuildFullInput(
        ReportExportService.SnapshotInput snapshot,
        IReadOnlyList<HealthFinding> detailedFindings,
        IisPatchCheckResult? patchResult,
        IReadOnlyList<CisBenchmarkItem>? cisItems,
        IReadOnlyList<PlainHttpEndpointRow>? coverageRows,
        BaselineCurrentState? baselineCurrent = null,
        IReadOnlyList<FarmBindingRow>? farmRows = null)
    {
        IisPatchCheckResult? resolvedPatch = patchResult;
        if (resolvedPatch is null)
        {
            try { resolvedPatch = new IisPatchService().Check(); }
            catch { resolvedPatch = null; }
        }

        IReadOnlyList<CisBenchmarkItem>? resolvedCis = cisItems;
        if (resolvedCis is null)
        {
            try { resolvedCis = new CisIisBenchmarkService().Inspect(); }
            catch { resolvedCis = Array.Empty<CisBenchmarkItem>(); }
        }

        ScheduledAuditStatus? sched = null;
        try { sched = new ScheduledTaskService().Inspect(); }
        catch { sched = null; }

        IReadOnlyList<AcmeManagedEntry> acme = Array.Empty<AcmeManagedEntry>();
        try { acme = AcmeClientService.LoadManagedEntries(); }
        catch { acme = Array.Empty<AcmeManagedEntry>(); }

        IReadOnlyList<JournalEntry> journal = Array.Empty<JournalEntry>();
        try { journal = ChangeJournalService.Read(); }
        catch { journal = Array.Empty<JournalEntry>(); }

        BaselineDriftReport? baselineDiff = null;
        if (baselineCurrent is not null)
        {
            try
            {
                var baseSvc = new BaselineService();
                var (savedSnap, _) = baseSvc.Load();
                if (savedSnap is not null)
                {
                    baselineDiff = baseSvc.Compare(
                        savedSnap,
                        baselineCurrent.Bindings,
                        baselineCurrent.HttpBindings,
                        baselineCurrent.Mappings,
                        baselineCurrent.Ccs);
                }
            }
            catch
            {
                baselineDiff = null;
            }
        }

        TransportProtocolStatus? transport = null;
        try { transport = HttpsPolicyService.ReadHttpTransportStatus(); }
        catch { transport = null; }

        var orgName = "";
        var footerText = "";
        try
        {
            var s = new AppSettingsService().Load().Settings;
            orgName = s.OrganizationName;
            footerText = s.ReportFooterText;
        }
        catch
        {
            // Defaults when settings cannot be read.
        }

        return new PdfReportInput(
            snapshot,
            detailedFindings,
            resolvedPatch,
            resolvedCis,
            coverageRows,
            sched,
            acme,
            journal,
            baselineDiff,
            farmRows,
            transport,
            orgName,
            footerText);
    }

    public static byte[] BuildPdfBytes(PdfReportInput input)
    {
        var snap = input.Snapshot;
        var findings = NormalizeFindings(input);
        var criticalCount = findings.Count(f => f.Severity.Equals("Critical", StringComparison.OrdinalIgnoreCase));
        var warningCount = findings.Count(f => f.Severity.Equals("Warning", StringComparison.OrdinalIgnoreCase));
        var infoCount = findings.Count - criticalCount - warningCount;
        var missingPatches = input.PatchResult?.Items.Count(i => i.State == IisPatchState.MissingPatch) ?? 0;
        var dueRenewals = snap.Renewals.Count(r => r.Due == "Yes");
        var httpSysIssues = snap.Mappings.Count(SslMappingReconciler.IsIssue);
        var cisApplicable = (input.CisItems ?? Array.Empty<CisBenchmarkItem>()).Where(c => c.CanApply).ToList();
        var cisCompliant = cisApplicable.Count(c => c.Status == CisIisBenchmarkService.Compliant);
        var score = ComputeHealthScore(criticalCount, warningCount, missingPatches, dueRenewals, httpSysIssues);

        var doc = new PdfCanvas(snap.MachineName, snap.GeneratedLocal, input.OrganizationName, input.ReportFooterText);

        // 1. Header Banner + Verdict Card + KPI Strip
        doc.DrawTitleHero(snap.MachineName, snap.GeneratedLocal, snap.Ccs.Availability.ToString(), score);
        doc.DrawVerdictBanner(score, criticalCount, warningCount, missingPatches);

        var kpis = new List<(string Label, string Value, PdfColor Accent)>
        {
            ("HTTPS Websites", snap.Bindings.Count.ToString(CultureInfo.InvariantCulture), PdfPalette.PrimaryBlue),
            ("Urgent Problems", criticalCount.ToString(CultureInfo.InvariantCulture), criticalCount > 0 ? PdfPalette.RedAccent : PdfPalette.GreenAccent),
            ("Missing IIS CVEs", missingPatches.ToString(CultureInfo.InvariantCulture), missingPatches > 0 ? PdfPalette.RedAccent : PdfPalette.GreenAccent),
            ("Renewals Due", dueRenewals.ToString(CultureInfo.InvariantCulture), dueRenewals > 0 ? PdfPalette.AmberAccent : PdfPalette.GreenAccent),
            ("CIS IIS Controls", cisApplicable.Count > 0 ? $"{cisCompliant}/{cisApplicable.Count}" : "N/A",
                cisApplicable.Count > 0 && cisCompliant < cisApplicable.Count ? PdfPalette.AmberAccent : PdfPalette.GreenAccent),
            ("Daily Auto-Checks", input.ScheduleStatus is { Exists: true, Enabled: true } ? "ON" : "OFF",
                input.ScheduleStatus is { Exists: true, Enabled: true } ? PdfPalette.GreenAccent : PdfPalette.AmberAccent)
        };
        doc.DrawKpiRow(kpis);

        // 2. Priority Section: Problems Found & Step-by-Step How to Fix Them
        doc.DrawSectionHeading("1. Problems Found & Step-by-Step Fix Guide");
        if (findings.Count == 0 && missingPatches == 0)
        {
            doc.DrawStatusNotice(
                PdfPalette.GreenBg,
                PdfPalette.GreenAccent,
                PdfPalette.GreenInk,
                "All clear! No critical problems, expired certificates, or missing IIS security patches were detected.");
        }
        else
        {
            doc.DrawParagraph(
                $"Found {criticalCount} urgent problem(s), {warningCount} warning(s), and {infoCount} informational note(s). " +
                "Fix items in top-to-bottom order using the instructions shown inside each card.",
                9.5,
                PdfPalette.MutedText);
            doc.Advance(6);

            foreach (var f in findings)
                doc.DrawProblemCard(f.Severity, f.Category, f.Target, f.PlainProblem, f.WhyItMatters, f.FixSteps);
        }

        // 3. IIS Security Patches (CVEs & CVSS)
        if (input.PatchResult is { } patch)
        {
            doc.DrawSectionHeading("2. IIS Security Patches (CVE & CVSS Status)");
            doc.DrawParagraph($"{patch.Headline}  ({patch.SourceText})", 9.0, PdfPalette.MutedText);
            doc.Advance(4);

            if (patch.Items.Count > 0)
            {
                var rows = patch.Items.Select(p => new PdfTableRow(
                    [
                        p.Cve,
                        p.CvssDisplay,
                        p.Title,
                        p.StatusText,
                        p.FixText
                    ],
                    p.State == IisPatchState.MissingPatch ? PdfTone.Bad : p.State == IisPatchState.NoFixListed ? PdfTone.Warn : PdfTone.Good)).ToList();

                doc.DrawTable(
                    ["CVE ID", "CVSS", "Vulnerability", "Server Status", "Recommended Fix"],
                    [78, 68, 152, 75, 150],
                    rows);
            }
        }

        // 4. Current Website HTTPS & Live TLS State
        doc.DrawSectionHeading("3. Websites & Certificate State");
        if (snap.Bindings.Count == 0)
        {
            doc.DrawStatusNotice(PdfPalette.BlueBg, PdfPalette.PrimaryBlue, PdfPalette.BlueInk,
                "No IIS HTTPS bindings were discovered on this server.");
        }
        else
        {
            var bindingRows = snap.Bindings.Select(b =>
            {
                var tone = IisService.IsBindingCritical(b) ? PdfTone.Bad : IisService.IsBindingWarning(b) ? PdfTone.Warn : PdfTone.Normal;
                var tls = string.IsNullOrWhiteSpace(b.LiveTls) ? "Not probed yet" : b.LiveTls;
                return new PdfTableRow(
                    [
                        b.SiteName,
                        string.IsNullOrWhiteSpace(b.HostName) ? b.BindingInformation : $"{b.HostName}:{b.Port}",
                        b.SslMode,
                        b.CertificateStatus,
                        string.IsNullOrWhiteSpace(b.CertificateExpiry) ? "-" : b.CertificateExpiry,
                        tls
                    ],
                    tone);
            }).ToList();

            doc.DrawTable(
                ["Website", "Host / Port", "Mode", "Cert Status", "Expires", "Live TLS Test"],
                [95, 128, 60, 88, 62, 90],
                bindingRows);
        }

        // 5. Renewal Posture & Managed Let's Encrypt Profiles
        if (snap.Renewals.Count > 0 || (input.AcmeEntries is { Count: > 0 }))
        {
            doc.DrawSectionHeading("4. Renewals & Automated ACME Status");
            if (snap.Renewals.Count > 0)
            {
                var renRows = snap.Renewals.Select(r => new PdfTableRow(
                    [
                        r.SiteName,
                        string.IsNullOrWhiteSpace(r.HostName) ? "-" : r.HostName,
                        r.ServedBy,
                        r.Expires,
                        r.DaysLeft,
                        r.Due,
                        r.Verdict
                    ],
                    r.SortRank == 0 ? PdfTone.Bad : r.SortRank is 1 or 2 ? PdfTone.Warn : PdfTone.Normal)).ToList();

                doc.DrawTable(
                    ["Website", "Host", "Served By", "Expires", "Days", "Due", "Action / Verdict"],
                    [82, 108, 64, 62, 36, 32, 139],
                    renRows);
            }

            if (input.AcmeEntries is { Count: > 0 })
            {
                doc.DrawParagraph(
                    $"Managed ACME profiles ({input.AcmeEntries.Count}): " +
                    string.Join(" | ", input.AcmeEntries.Select(a =>
                        $"{string.Join(",", a.Domains)} ({(a.UseStaging ? "Staging" : "Prod")}, exp {a.ExpiresUtc:yyyy-MM-dd})")),
                    8.5,
                    PdfPalette.MutedText);
                doc.Advance(6);
            }
        }

        // 6. Hardening & Plain HTTP Coverage
        var nonCompliantCis = cisApplicable.Where(c => c.Status != CisIisBenchmarkService.Compliant).ToList();
        var exposedHttp = (input.CoverageRows ?? Array.Empty<PlainHttpEndpointRow>())
            .Where(r => !r.IsLoopback && !r.LiveCheck.StartsWith("Redirects to HTTPS", StringComparison.OrdinalIgnoreCase))
            .ToList();

        if (nonCompliantCis.Count > 0 || exposedHttp.Count > 0 || input.ScheduleStatus is not null)
        {
            doc.DrawSectionHeading("5. Hardening, Unencrypted Endpoints & Automation");
            if (cisApplicable.Count > 0)
            {
                doc.DrawParagraph(
                    $"CIS IIS 10 Automated Controls: {cisCompliant} of {cisApplicable.Count} compliant." +
                    (nonCompliantCis.Count > 0
                        ? " Pending: " + string.Join(", ", nonCompliantCis.Take(6).Select(c => $"CIS {c.Id} ({c.Control})")) + "."
                        : " All automated CIS IIS controls match recommended targets."),
                    9.0,
                    PdfPalette.BodyText);
                doc.Advance(3);
            }

            if (input.ScheduleStatus is { } sched)
            {
                var schedText = sched.Exists && sched.Enabled
                    ? $"Automatic Daily Audits: ENABLED ({(sched.IsDaily ? "Daily" : "Weekly")} at {sched.Hour:00}:{sched.Minute:00}, Next run: {sched.NextRunDisplay})."
                    : "Automatic Daily Audits: OFF (enable under View -> Automatic Daily Audits to run unattended checks and --renew-acme).";
                doc.DrawParagraph(schedText, 9.0, PdfPalette.BodyText);
                doc.Advance(3);
            }

            if (input.TransportStatus is { } transport)
            {
                doc.DrawParagraph($"HTTP Transport: {transport.Summary}.", 9.0, PdfPalette.BodyText);
                doc.Advance(3);
            }

            if (input.BaselineDiff is { } diff)
            {
                if (!diff.HasDrift)
                {
                    doc.DrawStatusNotice(PdfPalette.GreenBg, PdfPalette.GreenAccent, PdfPalette.GreenInk, diff.Summary);
                }
                else
                {
                    doc.DrawParagraph(diff.Summary, 9.0, PdfPalette.AmberInk);
                    doc.Advance(3);
                    var diffRows = diff.Rows.Take(20).Select(d => new PdfTableRow(
                        [d.Category, d.Target, d.Change, d.Before, d.After],
                        d.Change.Equals("Removed", StringComparison.OrdinalIgnoreCase) ? PdfTone.Bad : PdfTone.Warn)).ToList();
                    doc.DrawTable(
                        ["Scope", "Target", "Change", "Baseline", "Current"],
                        [82, 130, 58, 126, 127],
                        diffRows);
                }
            }

            if (exposedHttp.Count > 0)
            {
                var httpRows = exposedHttp.Take(20).Select(h => new PdfTableRow(
                    [h.SiteName, h.Endpoint, h.Assessment, string.IsNullOrWhiteSpace(h.LiveCheck) ? "Not tested" : h.LiveCheck],
                    h.Assessment == "No HTTPS" ? PdfTone.Bad : PdfTone.Warn)).ToList();

                doc.DrawTable(
                    ["Website", "Plain HTTP Address", "Risk", "Live HTTP Check"],
                    [115, 168, 120, 120],
                    httpRows);
            }
        }

        // 7. Technical Appendix (HTTP.sys Issues, Unused Certs, Recent Change Journal)
        var mappingProblems = snap.Mappings.Where(SslMappingReconciler.IsIssue).ToList();
        var unusedCerts = snap.Certificates.Where(c => c.CanRemove).ToList();
        var recentJournal = (input.JournalEntries ?? Array.Empty<JournalEntry>()).TakeLast(8).Reverse().ToList();

        if (mappingProblems.Count > 0 || unusedCerts.Count > 0 || recentJournal.Count > 0)
        {
            doc.DrawSectionHeading("6. Technical Appendix (HTTP.sys, Unused Certs & Recent Audit Log)");

            if (mappingProblems.Count > 0)
            {
                var mRows = mappingProblems.Select(m => new PdfTableRow(
                    [m.Endpoint, m.EndpointType, m.IisBinding, m.ServedCertificate, m.Status],
                    PdfTone.Warn)).ToList();
                doc.DrawTable(
                    ["HTTP.sys Endpoint", "Type", "IIS Binding", "Served Thumbprint", "Reconciliation"],
                    [105, 85, 115, 110, 108],
                    mRows);
            }

            if (unusedCerts.Count > 0)
            {
                var cRows = unusedCerts.Take(15).Select(c => new PdfTableRow(
                    [c.Subject, c.NotAfter, c.Usage, c.Thumbprint],
                    c.IsExpired ? PdfTone.Bad : PdfTone.Warn)).ToList();
                doc.DrawTable(
                    ["Unused Certificate Subject", "Expires", "Usage", "Thumbprint"],
                    [175, 70, 108, 170],
                    cRows);
            }

            if (recentJournal.Count > 0)
            {
                var jRows = recentJournal.Select(j => new PdfTableRow(
                    [j.Time.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture), j.Action, j.Target, j.Result, j.Verification],
                    string.Equals(j.Result, "Failed", StringComparison.OrdinalIgnoreCase) ? PdfTone.Bad : PdfTone.Normal)).ToList();
                doc.DrawTable(
                    ["Time", "Action", "Target", "Result", "Verification"],
                    [82, 95, 118, 56, 172],
                    jRows);
            }
        }

        if (input.FarmRows is { Count: > 0 })
        {
            doc.DrawSectionHeading("7. Multi-Server Farm Certificate & Drift Inventory");
            var fRows = input.FarmRows.Take(35).Select(r => new PdfTableRow(
                [
                    r.ServerName,
                    r.SiteName,
                    string.IsNullOrWhiteSpace(r.HostName) ? r.BindingInformation : r.HostName,
                    r.SslMode,
                    string.IsNullOrWhiteSpace(r.CertificateThumbprint) ? "-" : r.CertificateThumbprint[..Math.Min(10, r.CertificateThumbprint.Length)] + "...",
                    r.Consistency,
                    string.IsNullOrWhiteSpace(r.DirectTlsStatus) ? "Not probed" : r.DirectTlsStatus
                ],
                r.Consistency.StartsWith("DRIFT", StringComparison.OrdinalIgnoreCase) || r.DirectTlsStatus.StartsWith("NODE MISMATCH", StringComparison.OrdinalIgnoreCase) || r.DirectTlsStatus.StartsWith("Failed", StringComparison.OrdinalIgnoreCase) ? PdfTone.Bad
                : r.Consistency.StartsWith("Present on", StringComparison.OrdinalIgnoreCase) ? PdfTone.Warn : PdfTone.Good)).ToList();

            doc.DrawTable(
                ["Server", "Website", "Host / Binding", "Mode", "Thumbprint", "Consistency", "Direct Node TLS"],
                [64, 76, 98, 52, 58, 86, 89],
                fRows);
        }

        return doc.Build();
    }

    private sealed record PdfFindingCard(
        string Severity,
        string Category,
        string Target,
        string PlainProblem,
        string WhyItMatters,
        string FixSteps);

    private static List<PdfFindingCard> NormalizeFindings(PdfReportInput input)
    {
        var cards = new List<PdfFindingCard>();
        var active = input.DetailedFindings.Where(f => !f.SuppressionActive).ToList();

        if (active.Count > 0)
        {
            foreach (var f in active)
            {
                var (why, fix) = ExplainAndFixFinding(f);
                cards.Add(new PdfFindingCard(
                    f.Severity,
                    string.IsNullOrWhiteSpace(f.Category) ? "Issue" : f.Category,
                    string.IsNullOrWhiteSpace(f.Target) ? input.Snapshot.MachineName : f.Target,
                    f.Message,
                    why,
                    fix));
            }
        }
        else
        {
            foreach (var raw in input.Snapshot.HealthFindings)
            {
                var sev = raw.StartsWith("[Critical]", StringComparison.OrdinalIgnoreCase) ? "Critical"
                    : raw.StartsWith("[Info]", StringComparison.OrdinalIgnoreCase) ? "Info"
                    : "Warning";
                var cleanMsg = raw.Replace("[Critical]", "", StringComparison.OrdinalIgnoreCase)
                    .Replace("[Warning]", "", StringComparison.OrdinalIgnoreCase)
                    .Replace("[Info]", "", StringComparison.OrdinalIgnoreCase)
                    .Trim();

                cards.Add(new PdfFindingCard(
                    sev,
                    "Compliance Finding",
                    input.Snapshot.MachineName,
                    cleanMsg,
                    "May affect HTTPS trust, browser compatibility, or server security.",
                    "Open MICRO-ISS-Manager -> Click 'Fix a Problem Step by Step' or inspect the affected tab listed above."));
            }
        }

        return cards
            .OrderBy(c => c.Severity.Equals("Critical", StringComparison.OrdinalIgnoreCase) ? 0
                : c.Severity.Equals("Warning", StringComparison.OrdinalIgnoreCase) ? 1 : 2)
            .ThenBy(c => c.Category, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static (string Why, string Fix) ExplainAndFixFinding(HealthFinding f) =>
        f.ActionKind switch
        {
            FindingActionKind.AssignCertificate => (
                "Visitors connecting over HTTPS may see a browser certificate error or failed handshake.",
                "In MICRO-ISS-Manager: Home -> '1. Add a Certificate' (choose .pfx or 'Get free Let's Encrypt cert'), select this website, apply, and verify live TLS."),
            FindingActionKind.SyncHttpSys => (
                "Windows kernel HTTP.sys serves a different certificate than what IIS configuration expects.",
                "In MICRO-ISS-Manager: open 'What visitors see (HTTP.sys)' -> pick this row -> click 'Sync HTTP.sys mapping' (runs natives httpapi.dll update)."),
            FindingActionKind.RemoveOrphanMapping => (
                "Stale kernel SSL mappings can hijack ports or confuse troubleshooting.",
                "In MICRO-ISS-Manager: open 'What visitors see (HTTP.sys)' -> select the orphan row -> click 'Delete orphan mapping'."),
            FindingActionKind.ConfigureCcs or FindingActionKind.FixCcsStoreFile => (
                "The Central Certificate Store cannot serve a valid <host>.pfx matching this binding.",
                "In MICRO-ISS-Manager: open 'Shared folder (CCS)' -> check folder status / fix filename ('Fix selected name') or import/renew the host .pfx file."),
            FindingActionKind.ProbeTls => (
                "The live HTTPS endpoint either did not respond, failed TLS validation, or differs from IIS settings.",
                "Run 'Test websites now' (or View -> 'Check External Reachability') to confirm DNS, firewall port 443, and served certificate."),
            FindingActionKind.AuditTlsProtocols or FindingActionKind.HardenTls => (
                "Deprecated SSL/TLS 1.0/1.1 protocols or weak ciphers expose connections to known downgrade attacks.",
                "In MICRO-ISS-Manager: Home -> '6. Protect This Server' (Recommended Server Security Pack) or View -> 'Harden TLS (SCHANNEL)', then restart W3SVC/Windows."),
            FindingActionKind.OpenHttpCoverage => (
                "Plain HTTP traffic is not encrypted; logins, cookies, or visitors can be intercepted.",
                "In MICRO-ISS-Manager: Home -> click 'Turn On HTTPS' on the HTTP-only website card, or open 'Unsafe web addresses' -> 'Apply HSTS / Redirect'."),
            FindingActionKind.OpenCisChecklist => (
                "IIS configuration allows legacy headers, TRACE, directory listing, or oversized URLs.",
                "In MICRO-ISS-Manager: click top bar 'CIS IIS Checklist' (or Home -> '6. Protect This Server') -> apply recommended CIS IIS 10 controls."),
            FindingActionKind.OpenIisPatchCheck => (
                "Known IIS / HTTP.sys security vulnerabilities are unpatched on this Windows build.",
                "In MICRO-ISS-Manager: click the top 'IIS Security Patches' hero card -> 'Install / Force Patches' -> 'Install Missing IIS Fixes' (and restart if prompted)."),
            FindingActionKind.RepairPrivateKeyAcl => (
                "IIS / Application Pool accounts cannot read the certificate's private key file, causing TLS handshake failures.",
                "In MICRO-ISS-Manager: double-click this finding (or open Certificate Details) -> click 'Grant IIS Key Read Access'."),
            _ => (
                "This configuration diverges from recommended IIS HTTPS hygiene.",
                string.IsNullOrWhiteSpace(f.ActionLabel)
                    ? "Open 'Problems' (F8) and double-click this finding to jump straight to the recommended remediation screen."
                    : $"Next step in MICRO-ISS-Manager: {f.ActionLabel}.")
        };

    internal static int ComputeHealthScore(int critical, int warnings, int missingPatches, int dueRenewals, int httpSysIssues)
    {
        var score = 100 - (critical * 16) - (missingPatches * 10) - (warnings * 5) - (dueRenewals * 4) - (httpSysIssues * 6);
        return Math.Clamp(score, 0, 100);
    }

    // -------------------------------------------------------------------------
    // Pure C# PDF 1.4 Canvas Writer
    // -------------------------------------------------------------------------

    private readonly record struct PdfColor(double R, double G, double B)
    {
        public string FillOp => string.Format(CultureInfo.InvariantCulture, "{0:0.###} {1:0.###} {2:0.###} rg", R, G, B);
        public string StrokeOp => string.Format(CultureInfo.InvariantCulture, "{0:0.###} {1:0.###} {2:0.###} RG", R, G, B);
    }

    private static class PdfPalette
    {
        public static readonly PdfColor DarkNavy = new(0.059, 0.090, 0.165);     // #0F172A
        public static readonly PdfColor PrimaryBlue = new(0.114, 0.306, 0.847);  // #1D4ED8
        public static readonly PdfColor LightBlueText = new(0.749, 0.859, 0.996);
        public static readonly PdfColor BodyText = new(0.059, 0.090, 0.165);
        public static readonly PdfColor MutedText = new(0.278, 0.333, 0.412);    // #475569
        public static readonly PdfColor Border = new(0.796, 0.835, 0.882);       // #CBD5E1
        public static readonly PdfColor Surface = new(0.973, 0.980, 0.988);      // #F8FAFC
        public static readonly PdfColor TableHeader = new(0.945, 0.961, 0.976);  // #F1F5F9
        public static readonly PdfColor White = new(1, 1, 1);

        public static readonly PdfColor RedAccent = new(0.863, 0.149, 0.149);    // #DC2626
        public static readonly PdfColor RedBg = new(0.996, 0.949, 0.949);        // #FEF2F2
        public static readonly PdfColor RedInk = new(0.600, 0.106, 0.106);       // #991B1B

        public static readonly PdfColor AmberAccent = new(0.851, 0.467, 0.024);  // #D97706
        public static readonly PdfColor AmberBg = new(1.000, 0.984, 0.922);      // #FFFBEB
        public static readonly PdfColor AmberInk = new(0.573, 0.251, 0.055);     // #92400E

        public static readonly PdfColor GreenAccent = new(0.086, 0.639, 0.290);  // #16A34A
        public static readonly PdfColor GreenBg = new(0.925, 0.992, 0.961);      // #ECFDF5
        public static readonly PdfColor GreenInk = new(0.086, 0.396, 0.204);     // #166534

        public static readonly PdfColor BlueBg = new(0.937, 0.965, 1.000);       // #EFF6FF
        public static readonly PdfColor BlueInk = new(0.118, 0.251, 0.686);      // #1E40AF
    }

    private enum PdfTone
    {
        Normal = 0,
        Good = 1,
        Warn = 2,
        Bad = 3
    }

    private sealed record PdfTableRow(IReadOnlyList<string> Cells, PdfTone Tone);

    private sealed class PdfCanvas
    {
        private const double PageWidth = 595.0;
        private const double PageHeight = 842.0;
        private const double Margin = 36.0;
        private const double ContentWidth = PageWidth - Margin * 2;
        private const double BottomLimit = PageHeight - 46.0;

        private readonly string _machineName;
        private readonly DateTime _generatedLocal;
        private readonly string _organizationName;
        private readonly string _footerText;
        private readonly List<StringBuilder> _pages = [];
        private StringBuilder _cur = null!;
        private double _y;

        public PdfCanvas(string machineName, DateTime generatedLocal, string organizationName = "", string footerText = "")
        {
            _machineName = Sanitize(machineName);
            _generatedLocal = generatedLocal;
            _organizationName = Sanitize(organizationName);
            _footerText = Sanitize(footerText);
            NewPage(firstPage: true);
        }

        public void Advance(double pts) => _y += pts;

        public void DrawTitleHero(string server, DateTime generated, string ccsState, int score)
        {
            // Navy rounded-feel banner at top of Page 1
            FillRect(Margin, _y, ContentWidth, 64, PdfPalette.DarkNavy);
            var heroTitle = string.IsNullOrWhiteSpace(_organizationName)
                ? "MICRO-ISS-Manager  V" + AppInfo.Version
                : $"{_organizationName}  --  MICRO-ISS-Manager V{AppInfo.Version}";
            DrawText(TruncateToWidth(heroTitle, 16, ContentWidth - 116), Margin + 14, _y + 22, 16, bold: true, PdfPalette.White);
            DrawText("IIS SSL, Certificate & Server Security Audit Report", Margin + 14, _y + 39, 10, bold: false, PdfPalette.LightBlueText);
            DrawText(
                $"Server: {server}   |   Generated: {generated:yyyy-MM-dd HH:mm:ss}   |   CCS: {ccsState}",
                Margin + 14,
                _y + 54,
                8.5,
                bold: false,
                PdfPalette.LightBlueText);

            // Health score pill on top-right
            var scoreBg = score >= 85 ? PdfPalette.GreenAccent : score >= 60 ? PdfPalette.AmberAccent : PdfPalette.RedAccent;
            FillRect(Margin + ContentWidth - 102, _y + 10, 88, 44, scoreBg);
            DrawText("HEALTH SCORE", Margin + ContentWidth - 95, _y + 22, 7.5, bold: true, PdfPalette.White);
            DrawText($"{score}/100", Margin + ContentWidth - 95, _y + 42, 16, bold: true, PdfPalette.White);

            _y += 74;
        }

        public void DrawVerdictBanner(int score, int critical, int warnings, int missingPatches)
        {
            PdfColor bg, accent, ink;
            string headline;
            if (critical > 0 || missingPatches > 0)
            {
                bg = PdfPalette.RedBg;
                accent = PdfPalette.RedAccent;
                ink = PdfPalette.RedInk;
                headline = $"ACTION NEEDED: {critical} urgent issue(s) and {missingPatches} missing IIS patch(es) require attention.";
            }
            else if (warnings > 0)
            {
                bg = PdfPalette.AmberBg;
                accent = PdfPalette.AmberAccent;
                ink = PdfPalette.AmberInk;
                headline = $"ATTENTION SOON: {warnings} warning item(s) to review before certificates expire or settings drift.";
            }
            else
            {
                bg = PdfPalette.GreenBg;
                accent = PdfPalette.GreenAccent;
                ink = PdfPalette.GreenInk;
                headline = $"ALL GOOD (Score {score}/100): Checked websites, TLS certificates, and IIS patches look healthy.";
            }

            DrawStatusNotice(bg, accent, ink, headline);
        }

        public void DrawKpiRow(IReadOnlyList<(string Label, string Value, PdfColor Accent)> items)
        {
            if (items.Count == 0) return;
            EnsureSpace(52);
            const double gap = 6.0;
            var cardWidth = (ContentWidth - gap * (items.Count - 1)) / items.Count;
            const double cardHeight = 42.0;

            for (var i = 0; i < items.Count; i++)
            {
                var x = Margin + i * (cardWidth + gap);
                FillStrokeRect(x, _y, cardWidth, cardHeight, PdfPalette.Surface, PdfPalette.Border);
                FillRect(x, _y, cardWidth, 3, items[i].Accent);
                DrawText(TruncateToWidth(items[i].Label, 7.5, cardWidth - 10), x + 6, _y + 15, 7.5, bold: false, PdfPalette.MutedText);
                DrawText(TruncateToWidth(items[i].Value, 12.0, cardWidth - 10), x + 6, _y + 33, 12.0, bold: true, PdfPalette.BodyText);
            }
            _y += cardHeight + 12;
        }

        public void DrawSectionHeading(string title)
        {
            EnsureSpace(34);
            _y += 6;
            DrawText(title, Margin, _y + 12, 12.5, bold: true, PdfPalette.DarkNavy);
            StrokeLine(Margin, _y + 17, Margin + ContentWidth, _y + 17, PdfPalette.PrimaryBlue, 1.2);
            _y += 24;
        }

        public void DrawParagraph(string text, double fontSize, PdfColor color)
        {
            var lines = WrapText(text, fontSize, ContentWidth);
            var lineHeight = fontSize + 3.5;
            foreach (var line in lines)
            {
                EnsureSpace(lineHeight + 2);
                DrawText(line, Margin, _y + fontSize, fontSize, bold: false, color);
                _y += lineHeight;
            }
        }

        public void DrawStatusNotice(PdfColor bg, PdfColor accent, PdfColor ink, string message)
        {
            var lines = WrapText(message, 9.5, ContentWidth - 22);
            var height = Math.Max(28, lines.Count * 13 + 12);
            EnsureSpace(height + 6);

            FillStrokeRect(Margin, _y, ContentWidth, height, bg, PdfPalette.Border);
            FillRect(Margin, _y, 5, height, accent);

            var ty = _y + 16;
            foreach (var line in lines)
            {
                DrawText(line, Margin + 12, ty, 9.5, bold: true, ink);
                ty += 13;
            }
            _y += height + 8;
        }

        public void DrawProblemCard(
            string severity,
            string category,
            string target,
            string problem,
            string why,
            string fix)
        {
            var isCrit = severity.Equals("Critical", StringComparison.OrdinalIgnoreCase);
            var isWarn = severity.Equals("Warning", StringComparison.OrdinalIgnoreCase);
            var bg = isCrit ? PdfPalette.RedBg : isWarn ? PdfPalette.AmberBg : PdfPalette.BlueBg;
            var accent = isCrit ? PdfPalette.RedAccent : isWarn ? PdfPalette.AmberAccent : PdfPalette.PrimaryBlue;
            var ink = isCrit ? PdfPalette.RedInk : isWarn ? PdfPalette.AmberInk : PdfPalette.BlueInk;
            var tag = isCrit ? "URGENT" : isWarn ? "SOON" : "INFO";

            var innerWidth = ContentWidth - 20;
            var probLines = WrapText($"What is wrong: {ClampText(problem, 900)}", 8.8, innerWidth);
            var whyLines = WrapText($"Why it matters: {ClampText(why, 450)}", 8.5, innerWidth);
            var fixLines = WrapText($"How to fix: {ClampText(fix, 700)}", 8.8, innerWidth);

            var cardHeight = 24 + (probLines.Count * 11.5) + (whyLines.Count * 11.0) + (fixLines.Count * 11.5) + 10;
            EnsureSpace(cardHeight + 6);

            FillStrokeRect(Margin, _y, ContentWidth, cardHeight, bg, PdfPalette.Border);
            FillRect(Margin, _y, 5, cardHeight, accent);

            // Badge + Title row
            FillRect(Margin + 12, _y + 7, 46, 13, accent);
            DrawText(tag, Margin + 18, _y + 16, 7.5, bold: true, PdfPalette.White);
            DrawText(TruncateToWidth($"{category}  --  {target}", 9.5, innerWidth - 54), Margin + 64, _y + 16.5, 9.5, bold: true, ink);

            var cy = _y + 30;
            foreach (var l in probLines)
            {
                DrawText(l, Margin + 12, cy, 8.8, bold: false, PdfPalette.BodyText);
                cy += 11.5;
            }
            foreach (var l in whyLines)
            {
                DrawText(l, Margin + 12, cy, 8.5, bold: false, PdfPalette.MutedText);
                cy += 11.0;
            }
            foreach (var l in fixLines)
            {
                DrawText(l, Margin + 12, cy, 8.8, bold: true, PdfPalette.DarkNavy);
                cy += 11.5;
            }

            _y += cardHeight + 6;
        }

        public void DrawTable(
            IReadOnlyList<string> headers,
            IReadOnlyList<double> colWidths,
            IReadOnlyList<PdfTableRow> rows)
        {
            const double fontSize = 7.8;
            const double lineHeight = 10.2;
            const double headerHeight = 20.0;

            void DrawHeader()
            {
                FillStrokeRect(Margin, _y, ContentWidth, headerHeight, PdfPalette.TableHeader, PdfPalette.Border);
                var hx = Margin;
                for (var c = 0; c < headers.Count; c++)
                {
                    DrawText(TruncateToWidth(headers[c], 8.0, colWidths[c] - 8), hx + 4, _y + 13.5, 8.0, bold: true, PdfPalette.DarkNavy);
                    hx += colWidths[c];
                }
                _y += headerHeight;
            }

            EnsureSpace(headerHeight + 24);
            DrawHeader();

            for (var r = 0; r < rows.Count; r++)
            {
                var row = rows[r];
                var wrappedCols = new List<List<string>>(headers.Count);
                var maxLines = 1;
                for (var c = 0; c < headers.Count; c++)
                {
                    var txt = c < row.Cells.Count ? row.Cells[c] : "";
                    var lines = WrapText(txt, fontSize, Math.Max(20, colWidths[c] - 8));
                    if (lines.Count > maxLines) maxLines = lines.Count;
                    wrappedCols.Add(lines);
                }

                var rowHeight = Math.Max(16.0, maxLines * lineHeight + 7.0);
                if (_y + rowHeight > BottomLimit)
                {
                    NewPage(firstPage: false);
                    DrawHeader();
                }

                var rowBg = row.Tone switch
                {
                    PdfTone.Bad => PdfPalette.RedBg,
                    PdfTone.Warn => PdfPalette.AmberBg,
                    PdfTone.Good => PdfPalette.GreenBg,
                    _ => (r % 2 == 1 ? PdfPalette.Surface : PdfPalette.White)
                };

                FillStrokeRect(Margin, _y, ContentWidth, rowHeight, rowBg, PdfPalette.Border);

                var cx = Margin;
                for (var c = 0; c < headers.Count; c++)
                {
                    var ty = _y + 11.5;
                    var textColor = row.Tone == PdfTone.Bad ? PdfPalette.RedInk
                        : row.Tone == PdfTone.Warn ? PdfPalette.AmberInk
                        : PdfPalette.BodyText;

                    foreach (var line in wrappedCols[c])
                    {
                        DrawText(line, cx + 4, ty, fontSize, bold: false, textColor);
                        ty += lineHeight;
                    }
                    cx += colWidths[c];
                }
                _y += rowHeight;
            }
            _y += 10;
        }

        private void EnsureSpace(double neededPts)
        {
            if (_y + neededPts > BottomLimit)
                NewPage(firstPage: false);
        }

        private void NewPage(bool firstPage)
        {
            _cur = new StringBuilder(4096);
            _pages.Add(_cur);
            _y = firstPage ? 30.0 : 48.0;
        }

        public byte[] Build()
        {
            // Stamp consistent running header (pages 2+) and footer (all pages) now that page count is known.
            var totalPages = _pages.Count;
            for (var i = 0; i < totalPages; i++)
            {
                var p = _pages[i];
                if (i > 0)
                {
                    var hdr = string.IsNullOrWhiteSpace(_organizationName)
                        ? $"MICRO-ISS-Manager V{AppInfo.Version} -- {_machineName}"
                        : $"{_organizationName} | MICRO-ISS-Manager V{AppInfo.Version} -- {_machineName}";
                    AppendText(p, TruncateToWidth(hdr, 8.0, ContentWidth), Margin, 24, 8.0, bold: true, PdfPalette.MutedText);
                    AppendLine(p, Margin, 29, Margin + ContentWidth, 29, PdfPalette.Border, 0.6);
                }

                var footerY = PageHeight - 24;
                AppendLine(p, Margin, footerY - 10, Margin + ContentWidth, footerY - 10, PdfPalette.Border, 0.6);
                var ftr = string.IsNullOrWhiteSpace(_footerText)
                    ? $"Generated {_generatedLocal:yyyy-MM-dd HH:mm}   |   Zero-Secret Compliance Snapshot"
                    : $"Generated {_generatedLocal:yyyy-MM-dd HH:mm}   |   {_footerText}";
                AppendText(
                    p,
                    TruncateToWidth(ftr, 8.0, ContentWidth - 80),
                    Margin,
                    footerY,
                    8.0,
                    bold: false,
                    PdfPalette.MutedText);

                var pageNumText = $"Page {i + 1} of {totalPages}";
                var pw = EstimateWidth(pageNumText, 8.0);
                AppendText(p, pageNumText, Margin + ContentWidth - pw, footerY, 8.0, bold: true, PdfPalette.MutedText);
            }

            return AssemblePdfDocument(_pages, _machineName);
        }

        private void DrawText(string text, double x, double topY, double size, bool bold, PdfColor color) =>
            AppendText(_cur, text, x, topY, size, bold, color);

        private static void AppendText(StringBuilder sb, string text, double x, double topY, double size, bool bold, PdfColor color)
        {
            var py = PageHeight - topY;
            var font = bold ? "/F2" : "/F1";
            sb.Append("BT ")
              .Append(color.FillOp).Append(' ')
              .Append(font).Append(' ')
              .Append(size.ToString("0.##", CultureInfo.InvariantCulture)).Append(" Tf ")
              .Append(x.ToString("0.##", CultureInfo.InvariantCulture)).Append(' ')
              .Append(py.ToString("0.##", CultureInfo.InvariantCulture)).Append(" Td (")
              .Append(EscapePdfString(Sanitize(text)))
              .AppendLine(") Tj ET");
        }

        private void FillRect(double x, double topY, double w, double h, PdfColor fill)
        {
            var py = PageHeight - topY - h;
            _cur.Append("q ")
                .Append(fill.FillOp).Append(' ')
                .AppendFormat(CultureInfo.InvariantCulture, "{0:0.##} {1:0.##} {2:0.##} {3:0.##} re f Q\n", x, py, w, h);
        }

        private void FillStrokeRect(double x, double topY, double w, double h, PdfColor fill, PdfColor stroke)
        {
            var py = PageHeight - topY - h;
            _cur.Append("q 0.5 w ")
                .Append(fill.FillOp).Append(' ')
                .Append(stroke.StrokeOp).Append(' ')
                .AppendFormat(CultureInfo.InvariantCulture, "{0:0.##} {1:0.##} {2:0.##} {3:0.##} re B Q\n", x, py, w, h);
        }

        private void StrokeLine(double x1, double topY1, double x2, double topY2, PdfColor stroke, double lineWidth) =>
            AppendLine(_cur, x1, topY1, x2, topY2, stroke, lineWidth);

        private static void AppendLine(StringBuilder sb, double x1, double topY1, double x2, double topY2, PdfColor stroke, double lineWidth)
        {
            sb.AppendFormat(CultureInfo.InvariantCulture, "q {0:0.##} w ", lineWidth)
              .Append(stroke.StrokeOp).Append(' ')
              .AppendFormat(CultureInfo.InvariantCulture, "{0:0.##} {1:0.##} m {2:0.##} {3:0.##} l S Q\n",
                  x1, PageHeight - topY1, x2, PageHeight - topY2);
        }

        private static List<string> WrapText(string text, double fontSize, double maxWidth)
        {
            var clean = Sanitize(text).Replace("\r\n", "\n").Replace('\r', '\n');
            var result = new List<string>();
            foreach (var rawPara in clean.Split('\n'))
            {
                if (string.IsNullOrWhiteSpace(rawPara))
                {
                    result.Add("");
                    continue;
                }

                var words = rawPara.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                var line = new StringBuilder();
                foreach (var w in words)
                {
                    var candidate = line.Length == 0 ? w : $"{line} {w}";
                    if (EstimateWidth(candidate, fontSize) <= maxWidth)
                    {
                        if (line.Length > 0) line.Append(' ');
                        line.Append(w);
                    }
                    else
                    {
                        if (line.Length > 0)
                        {
                            result.Add(line.ToString());
                            line.Clear();
                        }

                        // Break ultra-long tokens (like SHA-1 thumbprints or URLs) cleanly at column boundaries.
                        if (EstimateWidth(w, fontSize) > maxWidth)
                        {
                            var chunk = new StringBuilder();
                            foreach (var ch in w)
                            {
                                chunk.Append(ch);
                                if (EstimateWidth(chunk.ToString(), fontSize) > maxWidth - fontSize * 0.6)
                                {
                                    result.Add(chunk.ToString());
                                    chunk.Clear();
                                }
                            }
                            if (chunk.Length > 0)
                                line.Append(chunk);
                        }
                        else
                        {
                            line.Append(w);
                        }
                    }
                }
                if (line.Length > 0)
                    result.Add(line.ToString());
            }

            return result.Count == 0 ? [""] : result;
        }

        private static string ClampText(string text, int maxLen) =>
            string.IsNullOrEmpty(text) || text.Length <= maxLen
                ? text
                : text[..(maxLen - 3)].TrimEnd() + "...";

        private static string TruncateToWidth(string text, double fontSize, double maxWidth)
        {
            var clean = Sanitize(text);
            if (EstimateWidth(clean, fontSize) <= maxWidth)
                return clean;

            var sb = new StringBuilder();
            foreach (var ch in clean)
            {
                if (EstimateWidth(sb + "...", fontSize) > maxWidth)
                    break;
                sb.Append(ch);
            }
            return sb.ToString().TrimEnd() + "...";
        }

        private static double EstimateWidth(string text, double fontSize)
        {
            var units = 0.0;
            foreach (var ch in text)
            {
                units += ch switch
                {
                    'i' or 'l' or 'I' or '.' or ',' or ':' or ';' or '!' or '\'' or '|' => 0.28,
                    'f' or 'j' or 'r' or 't' or ' ' or '-' or '/' or '(' or ')' => 0.34,
                    'm' or 'w' or 'M' or 'W' => 0.78,
                    >= 'A' and <= 'Z' => 0.65,
                    >= '0' and <= '9' => 0.56,
                    _ => 0.52
                };
            }
            return units * fontSize;
        }

        private static string Sanitize(string value)
        {
            if (string.IsNullOrEmpty(value)) return "";
            var sb = new StringBuilder(value.Length);
            foreach (var ch in value)
            {
                switch (ch)
                {
                    case '\u2192': sb.Append("->"); break;
                    case '\u2190': sb.Append("<-"); break;
                    case '\u2014' or '\u2013': sb.Append('-'); break;
                    case '\u2022': sb.Append('*'); break;
                    case '\u2026': sb.Append("..."); break;
                    case '\u2713': sb.Append("[OK]"); break;
                    case '\u2715': sb.Append("[X]"); break;
                    case '\u2605': sb.Append('*'); break;
                    case '\u2018' or '\u2019': sb.Append('\''); break;
                    case '\u201C' or '\u201D': sb.Append('"'); break;
                    case '\n' or '\r' or '\t': sb.Append(ch); break;
                    default:
                        sb.Append(ch >= 32 && ch <= 126 ? ch : '?');
                        break;
                }
            }
            return sb.ToString();
        }

        private static string EscapePdfString(string text) =>
            text.Replace("\\", "\\\\").Replace("(", "\\(").Replace(")", "\\)");

        private static byte[] AssemblePdfDocument(IReadOnlyList<StringBuilder> pageStreams, string machineName)
        {
            using var ms = new MemoryStream();
            void WriteAscii(string s) => ms.Write(Encoding.ASCII.GetBytes(s));

            // PDF Header + binary marker
            WriteAscii("%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");

            var offsets = new List<long>();
            // Objects:
            // 1: Catalog, 2: Pages, 3: F1 Helvetica, 4: F2 Helvetica-Bold, 5: Info
            // Followed per page i by (6 + 2*i): Page obj, (7 + 2*i): Content stream obj
            var firstPageObjId = 6;
            var kidsRefs = string.Join(" ", Enumerable.Range(0, pageStreams.Count).Select(i => $"{firstPageObjId + i * 2} 0 R"));

            void StartObj(int id)
            {
                while (offsets.Count < id) offsets.Add(0);
                offsets[id - 1] = ms.Position;
                WriteAscii($"{id} 0 obj\n");
            }

            StartObj(1);
            WriteAscii("<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");

            StartObj(2);
            WriteAscii($"<< /Type /Pages /Kids [ {kidsRefs} ] /Count {pageStreams.Count} >>\nendobj\n");

            StartObj(3);
            WriteAscii("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>\nendobj\n");

            StartObj(4);
            WriteAscii("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>\nendobj\n");

            StartObj(5);
            WriteAscii($"<< /Title ({EscapePdfString($"IIS SSL Security Report - {machineName}")}) /Producer (MICRO-ISS-Manager V{AppInfo.Version}) >>\nendobj\n");

            for (var i = 0; i < pageStreams.Count; i++)
            {
                var pageObjId = firstPageObjId + i * 2;
                var streamObjId = pageObjId + 1;

                StartObj(pageObjId);
                WriteAscii(
                    $"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {PageWidth:0} {PageHeight:0}] " +
                    $"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents {streamObjId} 0 R >>\nendobj\n");

                var rawContent = Encoding.ASCII.GetBytes(pageStreams[i].ToString());
                byte[] compressed;
                using (var compMs = new MemoryStream())
                {
                    using (var zlib = new ZLibStream(compMs, CompressionLevel.Optimal, leaveOpen: true))
                        zlib.Write(rawContent, 0, rawContent.Length);
                    compressed = compMs.ToArray();
                }

                StartObj(streamObjId);
                WriteAscii($"<< /Length {compressed.Length} /Filter /FlateDecode >>\nstream\n");
                ms.Write(compressed, 0, compressed.Length);
                WriteAscii("\nendstream\nendobj\n");
            }

            var xrefOffset = ms.Position;
            WriteAscii($"xref\n0 {offsets.Count + 1}\n");
            WriteAscii("0000000000 65535 f \n");
            foreach (var off in offsets)
                WriteAscii($"{off:D10} 00000 n \n");

            WriteAscii($"trailer\n<< /Size {offsets.Count + 1} /Root 1 0 R /Info 5 0 R >>\nstartxref\n{xrefOffset}\n%%EOF\n");
            return ms.ToArray();
        }
    }
}
