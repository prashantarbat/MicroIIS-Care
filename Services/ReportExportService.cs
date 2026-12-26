using System.Net;
using System.Text;
using System.Text.Json;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

/// <summary>
/// Exports a point-in-time diagnostic and compliance snapshot (CSV, JSON, or self-contained HTML)
/// combining IIS bindings, HTTP.sys reconciliation, live TLS probe results, CCS status, and renewal posture.
/// </summary>
public static class ReportExportService
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    public sealed record SnapshotInput(
        DateTime GeneratedLocal,
        string MachineName,
        IReadOnlyList<BindingRecord> Bindings,
        IReadOnlyList<SslMappingRow> Mappings,
        IReadOnlyList<CertificateHygieneRow> Certificates,
        CcsState Ccs,
        IReadOnlyList<CcsBindingResolution> CcsBindings,
        IReadOnlyList<CcsCertificateFile> CcsFiles,
        IReadOnlyList<RenewalRow> Renewals,
        IReadOnlyList<string> HealthFindings);

    public static void ExportJson(string path, SnapshotInput data)
    {
        File.WriteAllText(path, JsonSerializer.Serialize(data, JsonOptions), Encoding.UTF8);
    }

    public static void ExportCsv(string path, SnapshotInput data)
    {
        var renewalByKey = data.Renewals
            .GroupBy(r => $"{r.SiteName}|{r.BindingInformation}", StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        var sb = new StringBuilder();
        sb.AppendLine(string.Join(",",
            "SiteName", "BindingInformation", "HostName", "SslMode", "SslFlags",
            "IisThumbprint", "IisStore", "IisCertStatus",
            "LiveTls", "LiveTlsServed", "LiveTlsIssuer", "LiveTlsHostMatch", "LiveTlsChain", "LiveTlsExpiry",
            "RenewalServedBy", "RenewalExpires", "DaysLeft", "RenewalDue", "RenewalVerdict", "Handoff"));

        foreach (var b in data.Bindings)
        {
            renewalByKey.TryGetValue($"{b.SiteName}|{b.BindingInformation}", out var ren);
            sb.AppendLine(string.Join(",",
                Csv(b.SiteName),
                Csv(b.BindingInformation),
                Csv(b.DisplayHost),
                Csv(b.SslMode),
                b.SslFlags.ToString(),
                Csv(b.CertificateThumbprint),
                Csv(b.CertificateStore),
                Csv(b.CertificateStatus),
                Csv(b.LiveTls),
                Csv(b.LiveTlsServed),
                Csv(b.LiveTlsIssuer),
                Csv(b.LiveTlsHostMatch),
                Csv(b.LiveTlsChainStatus),
                Csv(b.LiveTlsExpiry),
                Csv(ren?.ServedBy ?? ""),
                Csv(ren?.Expires ?? ""),
                Csv(ren?.DaysLeft ?? ""),
                Csv(ren?.Due ?? ""),
                Csv(ren?.Verdict ?? ""),
                Csv(ren?.Handoff ?? "")));
        }

        File.WriteAllText(path, sb.ToString(), new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
    }

    public static void ExportHtml(string path, SnapshotInput data)
    {
        var sb = new StringBuilder();
        sb.AppendLine("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">");
        sb.AppendLine("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">");
        sb.AppendLine($"<title>IIS SSL Compliance Report — {Enc(data.MachineName)}</title>");
        sb.AppendLine("<style>");
        sb.AppendLine("*{box-sizing:border-box} body{font-family:Segoe UI,system-ui,-apple-system,Arial,sans-serif;margin:24px;color:#0f172a;background:#f8fafc;line-height:1.45}");
        sb.AppendLine("h1{margin:0 0 6px;font-size:22px} h2{margin:24px 0 8px;font-size:16px;color:#1e293b;border-bottom:1px solid #e2e8f0;padding-bottom:4px}");
        sb.AppendLine(".meta{color:#475569;margin-bottom:16px;font-size:13px}");
        sb.AppendLine(".cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:18px}");
        sb.AppendLine(".card{background:#fff;border:1px solid #cbd5e1;border-left:4px solid #3b82f6;border-radius:6px;padding:10px 14px}");
        sb.AppendLine(".card.bad{border-left-color:#dc2626} .card.warn{border-left-color:#d97706} .card.ok{border-left-color:#16a34a}");
        sb.AppendLine(".card span{font-size:12px;color:#475569;display:block} .card b{font-size:20px;display:block;margin-top:2px}");
        sb.AppendLine(".toolbar{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:12px 0 18px;background:#fff;border:1px solid #e2e8f0;border-radius:6px;padding:10px}");
        sb.AppendLine(".toolbar input{flex:1;min-width:220px;padding:6px 10px;border:1px solid #cbd5e1;border-radius:4px;font-size:13px}");
        sb.AppendLine(".toolbar button{padding:6px 12px;border:1px solid #cbd5e1;border-radius:4px;background:#f1f5f9;cursor:pointer;font-size:13px}");
        sb.AppendLine(".toolbar button.active{background:#1d4ed8;color:#fff;border-color:#1d4ed8}");
        sb.AppendLine(".ccs-box{background:#fff;border:1px solid #cbd5e1;border-radius:6px;padding:10px 14px;margin-bottom:16px;font-size:13px}");
        sb.AppendLine("table{border-collapse:collapse;width:100%;background:#fff;margin-bottom:18px;font-size:12.5px;border:1px solid #e2e8f0}");
        sb.AppendLine("th,td{border-bottom:1px solid #e2e8f0;padding:7px 9px;text-align:left;vertical-align:top}");
        sb.AppendLine("th{background:#f1f5f9;font-weight:600;color:#1e293b} tr.warn{background:#fffbeb} tr.bad{background:#fef2f2} tr.hidden{display:none}");
        sb.AppendLine("ul.findings{background:#fff;border:1px solid #e2e8f0;padding:12px 28px;border-radius:6px;font-size:13px}");
        sb.AppendLine(".badge{display:inline-block;padding:1px 7px;border-radius:10px;font-size:11px;font-weight:600}");
        sb.AppendLine(".badge.bad{background:#fee2e2;color:#991b1b} .badge.warn{background:#fef3c7;color:#92400e} .badge.ok{background:#dcfce7;color:#166534}");
        sb.AppendLine("@media print{body{margin:8px;background:#fff}.toolbar{display:none}tr.hidden{display:table-row}}");
        sb.AppendLine("</style></head><body>");

        sb.AppendLine($"<h1>{AppInfo.ProductName} — Diagnostic &amp; Compliance Report</h1>");
        sb.AppendLine($"<div class=\"meta\">Server: <b>{Enc(data.MachineName)}</b> &nbsp;|&nbsp; Generated: <b>{data.GeneratedLocal:yyyy-MM-dd HH:mm:ss}</b> &nbsp;|&nbsp; CCS: <b>{Enc(data.Ccs.Availability.ToString())}</b></div>");

        var dueCount = data.Renewals.Count(r => r.Due == "Yes");
        var issueCount = data.Mappings.Count(SslMappingReconciler.IsIssue);
        var unusedCerts = data.Certificates.Count(c => c.CanRemove);
        var criticalFindings = data.HealthFindings.Count(f => f.StartsWith("[Critical]", StringComparison.OrdinalIgnoreCase));

        sb.AppendLine("<div class=\"cards\">");
        sb.AppendLine($"<div class=\"card\"><span>HTTPS Bindings</span><b>{data.Bindings.Count}</b></div>");
        sb.AppendLine($"<div class=\"card {(criticalFindings > 0 ? "bad" : data.HealthFindings.Count > 0 ? "warn" : "ok")}\"><span>Findings</span><b>{data.HealthFindings.Count} ({criticalFindings} critical)</b></div>");
        sb.AppendLine($"<div class=\"card {(issueCount > 0 ? "warn" : "ok")}\"><span>HTTP.sys Issues</span><b>{issueCount}</b></div>");
        sb.AppendLine($"<div class=\"card {(dueCount > 0 ? "warn" : "ok")}\"><span>Renewals Due</span><b>{dueCount}</b></div>");
        sb.AppendLine($"<div class=\"card\"><span>CCS Store Files</span><b>{data.CcsFiles.Count}</b></div>");
        sb.AppendLine($"<div class=\"card\"><span>Unused Machine Certs</span><b>{unusedCerts}</b></div>");
        sb.AppendLine("</div>");

        sb.AppendLine("<div class=\"toolbar\">");
        sb.AppendLine("<input id=\"reportFilter\" type=\"search\" placeholder=\"Filter report tables by site, host, thumbprint, status, or issuer…\" oninput=\"applyReportFilter()\">");
        sb.AppendLine("<button type=\"button\" id=\"btnAll\" class=\"active\" onclick=\"setIssueMode(false)\">All rows</button>");
        sb.AppendLine("<button type=\"button\" id=\"btnIssues\" onclick=\"setIssueMode(true)\">Issues only</button>");
        sb.AppendLine("</div>");

        if (!string.IsNullOrWhiteSpace(data.Ccs.Detail))
        {
            sb.AppendLine($"<div class=\"ccs-box\"><b>Central Certificate Store:</b> {Enc(data.Ccs.Detail)}</div>");
        }

        if (data.HealthFindings.Count > 0)
        {
            sb.AppendLine("<h2>Binding &amp; Topology Findings</h2><ul class=\"findings\">");
            foreach (var f in data.HealthFindings)
                sb.AppendLine($"<li>{Enc(f)}</li>");
            sb.AppendLine("</ul>");
        }

        sb.AppendLine("<h2>HTTPS Bindings &amp; Live TLS</h2><table class=\"filterable\"><thead><tr><th>Site</th><th>Binding</th><th>Mode</th><th>IIS Cert Status</th><th>TLS Verify</th><th>TLS Served</th><th>TLS Issuer</th><th>TLS Expiry</th></tr></thead><tbody>");
        foreach (var b in data.Bindings)
        {
            var cls = IisService.IsBindingCritical(b)
                ? " class=\"bad\""
                : IisService.IsBindingWarning(b)
                    ? " class=\"warn\""
                    : "";
            sb.AppendLine($"<tr{cls}><td>{Enc(b.SiteName)}</td><td>{Enc(b.BindingInformation)}</td><td>{Enc(b.SslMode)}</td><td>{Enc(b.CertificateStatus)}</td><td>{Enc(b.LiveTls)}</td><td>{Enc(b.LiveTlsServed)}</td><td>{Enc(b.LiveTlsIssuer)}</td><td>{Enc(b.LiveTlsExpiry)}</td></tr>");
        }
        sb.AppendLine("</tbody></table>");

        sb.AppendLine("<h2>Renewal Posture</h2><table class=\"filterable\"><thead><tr><th>Site</th><th>Host</th><th>Served By</th><th>Expires</th><th>Days Left</th><th>Due</th><th>Verdict</th><th>Handoff</th></tr></thead><tbody>");
        foreach (var r in data.Renewals)
        {
            var cls = r.SortRank == 0 ? " class=\"bad\"" : r.SortRank is 1 or 2 ? " class=\"warn\"" : "";
            sb.AppendLine($"<tr{cls}><td>{Enc(r.SiteName)}</td><td>{Enc(r.HostName)}</td><td>{Enc(r.ServedBy)}</td><td>{Enc(r.Expires)}</td><td>{Enc(r.DaysLeft)}</td><td>{Enc(r.Due)}</td><td>{Enc(r.Verdict)}</td><td>{Enc(r.Handoff)}</td></tr>");
        }
        sb.AppendLine("</tbody></table>");

        sb.AppendLine("<h2>HTTP.sys Reconciliation</h2><table class=\"filterable\"><thead><tr><th>Endpoint</th><th>Type</th><th>IIS Binding</th><th>Served Cert</th><th>Status</th></tr></thead><tbody>");
        foreach (var m in data.Mappings)
        {
            var cls = m.Status.StartsWith("MISMATCH", StringComparison.OrdinalIgnoreCase) || m.Status.StartsWith("No HTTP.sys", StringComparison.OrdinalIgnoreCase)
                ? " class=\"bad\""
                : SslMappingReconciler.IsIssue(m) ? " class=\"warn\"" : "";
            sb.AppendLine($"<tr{cls}><td>{Enc(m.Endpoint)}</td><td>{Enc(m.EndpointType)}</td><td>{Enc(m.IisBinding)}</td><td>{Enc(m.ServedCertificate)}</td><td>{Enc(m.Status)}</td></tr>");
        }
        sb.AppendLine("</tbody></table>");

        if (data.CcsBindings.Count > 0 || data.CcsFiles.Count > 0)
        {
            sb.AppendLine("<h2>Central Certificate Store (CCS)</h2><table class=\"filterable\"><thead><tr><th>Site</th><th>Binding</th><th>Host</th><th>Expected File</th><th>Resolved File</th><th>Status</th></tr></thead><tbody>");
            foreach (var c in data.CcsBindings)
            {
                var cls = c.Ok ? "" : " class=\"bad\"";
                sb.AppendLine($"<tr{cls}><td>{Enc(c.SiteName)}</td><td>{Enc(c.BindingInformation)}</td><td>{Enc(c.HostName)}</td><td>{Enc(c.ExpectedFile)}</td><td>{Enc(c.ResolvedFile)}</td><td>{Enc(c.Status)}</td></tr>");
            }
            sb.AppendLine("</tbody></table>");
        }

        if (data.Certificates.Count > 0)
        {
            sb.AppendLine("<h2>LocalMachine Certificates &amp; Hygiene</h2><table class=\"filterable\"><thead><tr><th>Subject</th><th>Expires</th><th>Private Key</th><th>Usage</th><th>Used By</th><th>Thumbprint</th></tr></thead><tbody>");
            foreach (var c in data.Certificates)
            {
                var cls = c.Usage.Contains("EXPIRED", StringComparison.OrdinalIgnoreCase)
                    ? " class=\"bad\""
                    : c.IsExpired || c.Usage.StartsWith("Superseded", StringComparison.Ordinal) || c.Usage == "Unused"
                        ? " class=\"warn\""
                        : "";
                sb.AppendLine($"<tr{cls}><td>{Enc(c.Subject)}</td><td>{Enc(c.NotAfter)}</td><td>{Enc(c.HasPrivateKey)}</td><td>{Enc(c.Usage)}</td><td>{Enc(c.UsedBy)}</td><td>{Enc(c.Thumbprint)}</td></tr>");
            }
            sb.AppendLine("</tbody></table>");
        }

        sb.AppendLine("<script>");
        sb.AppendLine("let issuesOnly = false;");
        sb.AppendLine("function setIssueMode(val){issuesOnly=val;document.getElementById('btnAll').classList.toggle('active',!val);document.getElementById('btnIssues').classList.toggle('active',val);applyReportFilter();}");
        sb.AppendLine("function applyReportFilter(){const q=(document.getElementById('reportFilter').value||'').trim().toLowerCase().split(/\\s+/).filter(Boolean);document.querySelectorAll('table.filterable tbody tr').forEach(tr=>{const isIssue=tr.classList.contains('bad')||tr.classList.contains('warn');const txt=tr.textContent.toLowerCase();const ok=(!issuesOnly||isIssue)&&q.every(t=>txt.includes(t));tr.classList.toggle('hidden',!ok);});}");
        sb.AppendLine("</script>");
        sb.AppendLine("</body></html>");
        File.WriteAllText(path, sb.ToString(), Encoding.UTF8);
    }

    public static string BuildTableCsv(IEnumerable<string> headers, IEnumerable<IReadOnlyList<string>> rows)
    {
        var sb = new StringBuilder();
        sb.AppendLine(string.Join(",", headers.Select(h => Csv(h ?? ""))));
        foreach (var row in rows)
            sb.AppendLine(string.Join(",", row.Select(v => Csv(v ?? ""))));
        return sb.ToString();
    }

    public static string BuildIisPatchesCsv(IisPatchCheckResult result)
    {
        string[] headers = ["CVE", "CVSS", "CVSS_Score", "CVSS_Vector", "Severity", "Problem", "WhatItDoes", "Exploited", "YourServer", "WhatToDo", "Detail", "Windows", "CheckedSource"];
        var rows = result.Items.Select(item => (IReadOnlyList<string>)
        [
            item.Cve,
            item.CvssDisplay,
            item.CvssScore,
            item.CvssVector,
            item.Severity,
            item.Title,
            item.WhatItDoes,
            item.Exploited,
            item.StatusText,
            item.FixText,
            item.Detail,
            result.WindowsText,
            result.SourceText
        ]);
        return BuildTableCsv(headers, rows);
    }

    public static void ExportIisPatchesCsv(string path, IisPatchCheckResult result) =>
        File.WriteAllText(path, BuildIisPatchesCsv(result), new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));

    public static string BuildCisChecklistCsv(IReadOnlyList<CisBenchmarkItem> items) =>
        BuildTableCsv(
            ["Id", "Level", "Control", "Current", "Target", "Status", "CanApply", "Guidance"],
            items.Select(item => (IReadOnlyList<string>)
            [
                item.Id,
                item.Level,
                item.Control,
                item.Current,
                item.Target,
                item.Status,
                item.CanApply ? "Yes" : "No",
                item.Guidance
            ]));

    public static void ExportCisChecklistCsv(string path, IReadOnlyList<CisBenchmarkItem> items) =>
        File.WriteAllText(path, BuildCisChecklistCsv(items), new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));

    internal static string Csv(string value)
    {
        if (string.IsNullOrEmpty(value))
            return "";

        // Neutralize spreadsheet formula injection (=, +, @, leading tab, or non-numeric leading -).
        var safe = value;
        var first = safe[0];
        var isNegativeNumber = first == '-' && double.TryParse(safe, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out _);
        if (first is '=' or '+' or '@' or '\t' || (first == '-' && !isNegativeNumber))
            safe = "'" + safe;

        if (safe.Contains('"') || safe.Contains(',') || safe.Contains('\n') || safe.Contains('\r'))
            return "\"" + safe.Replace("\"", "\"\"") + "\"";
        return safe;
    }

    private static string Enc(string value) => WebUtility.HtmlEncode(value);
}
