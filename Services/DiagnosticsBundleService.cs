using System.IO.Compression;
using System.Text;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

public sealed record DiagnosticsBundleResult(
    bool Ok,
    string Error,
    string ZipPath,
    IReadOnlyList<string> IncludedFiles,
    IReadOnlyList<string> Warnings);

/// <summary>
/// Packages a zero-secret compliance &amp; diagnostic bundle (.zip) purely in C# using
/// <see cref="ZipFile"/>: HTML/JSON/CSV compliance reports, CIS IIS 10 checklist CSV, system
/// readiness summary, and change journal export.
/// </summary>
public static class DiagnosticsBundleService
{
    public static DiagnosticsBundleResult Export(
        string destinationZipPath,
        ReportExportService.SnapshotInput snapshot,
        AppSettings settings,
        IReadOnlyList<CisBenchmarkItem>? cisItems = null,
        IReadOnlyList<string>? extraWarnings = null)
    {
        if (string.IsNullOrWhiteSpace(destinationZipPath))
            return new DiagnosticsBundleResult(false, "Choose a destination .zip file path.", "", Array.Empty<string>(), Array.Empty<string>());

        var fullZipPath = Path.GetFullPath(destinationZipPath.Trim());
        var stageDir = Path.Combine(Path.GetTempPath(), $"micron-bundle-{Guid.NewGuid():N}");
        var tempZip = Path.Combine(Path.GetTempPath(), $"micron-bundle-{Guid.NewGuid():N}.zip");
        var included = new List<string>();
        var warnings = new List<string>();

        try
        {
            Directory.CreateDirectory(stageDir);

            ReportExportService.ExportHtml(Path.Combine(stageDir, "compliance-report.html"), snapshot);
            included.Add("compliance-report.html");

            ReportExportService.ExportJson(Path.Combine(stageDir, "compliance-snapshot.json"), snapshot);
            included.Add("compliance-snapshot.json");

            ReportExportService.ExportCsv(Path.Combine(stageDir, "bindings-report.csv"), snapshot);
            included.Add("bindings-report.csv");

            var checklist = cisItems ?? new CisIisBenchmarkService().Inspect();
            ReportExportService.ExportCisChecklistCsv(Path.Combine(stageDir, "cis-iis10-checklist.csv"), checklist);
            included.Add("cis-iis10-checklist.csv");

            var patchResult = new IisPatchService().Check();
            ReportExportService.ExportIisPatchesCsv(Path.Combine(stageDir, "iis-security-patches.csv"), patchResult);
            included.Add("iis-security-patches.csv");

            PdfReportService.Export(
                Path.Combine(stageDir, "compliance-report.pdf"),
                PdfReportService.BuildFullInput(snapshot, Array.Empty<HealthFinding>(), patchResult, checklist, null));
            included.Add("compliance-report.pdf");

            var readiness = new ReadinessCheckService().Run(settings);
            var readinessText = new StringBuilder();
            readinessText.AppendLine($"System Readiness Summary: {readiness.Summary}");
            readinessText.AppendLine();
            foreach (var check in readiness.Checks)
            {
                readinessText.AppendLine($"[{check.Status}] {check.Name}");
                readinessText.AppendLine($"  Detail: {check.Detail}");
                if (!string.IsNullOrWhiteSpace(check.NextStep))
                    readinessText.AppendLine($"  Next step: {check.NextStep}");
            }

            if (extraWarnings is { Count: > 0 })
            {
                readinessText.AppendLine();
                readinessText.AppendLine("Additional Warnings:");
                foreach (var ew in extraWarnings)
                    readinessText.AppendLine($"  - {ew}");
            }

            File.WriteAllText(Path.Combine(stageDir, "readiness-report.txt"), readinessText.ToString(), Encoding.UTF8);
            included.Add("readiness-report.txt");

            var journalPath = Path.Combine(stageDir, "change-journal.csv");
            var (journalOk, _, journalError) = ChangeJournalService.Export(journalPath);
            if (journalOk && File.Exists(journalPath))
                included.Add("change-journal.csv");
            else if (!string.IsNullOrWhiteSpace(journalError))
                warnings.Add($"Change journal skipped: {journalError}");

            var automation = new StringBuilder();
            var acmeEntries = AcmeClientService.LoadManagedEntries();
            automation.AppendLine($"Managed ACME Certificates ({acmeEntries.Count}):");
            foreach (var e in acmeEntries)
            {
                automation.AppendLine($"  - {string.Join(", ", e.Domains)} | {(e.UseDns01 ? "DNS-01" : "HTTP-01")} | {(e.UseStaging ? "Staging" : "Production")} | ExpiresUtc={e.ExpiresUtc:yyyy-MM-dd} | Thumbprint={e.LastThumbprint}");
            }
            automation.AppendLine();
            var schedStatus = new ScheduledTaskService().Inspect();
            automation.AppendLine($"Scheduled Daily Audit Task ({ScheduledTaskService.DefaultTaskName}):");
            automation.AppendLine($"  Exists={schedStatus.Exists}, Enabled={schedStatus.Enabled}, NextRun={schedStatus.NextRunDisplay}, LastRun={schedStatus.LastRunDisplay}");
            automation.AppendLine($"  Arguments={schedStatus.ArgumentsDisplay}");
            if (!string.IsNullOrWhiteSpace(schedStatus.Error))
                automation.AppendLine($"  Error={schedStatus.Error}");
            File.WriteAllText(Path.Combine(stageDir, "automation-status.txt"), automation.ToString(), Encoding.UTF8);
            included.Add("automation-status.txt");

            var lastCheckPath = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "MICRON",
                "IIS-SSL-Manager",
                "last-check-state.json");
            if (File.Exists(lastCheckPath))
            {
                File.Copy(lastCheckPath, Path.Combine(stageDir, "last-check-state.json"), overwrite: true);
                included.Add("last-check-state.json");
            }

            var manifest = new StringBuilder();
            manifest.AppendLine($"Product: MICRO-ISS-Manager V{AppInfo.Version}");
            manifest.AppendLine($"Server: {snapshot.MachineName}");
            manifest.AppendLine($"GeneratedLocal: {snapshot.GeneratedLocal:yyyy-MM-dd HH:mm:ss zzz}");
            manifest.AppendLine($"IncludedFiles: {string.Join(", ", included)}");
            manifest.AppendLine("Security: Secrets, passwords, and private keys are never included in this bundle.");
            if (warnings.Count > 0)
            {
                manifest.AppendLine("Warnings:");
                foreach (var w in warnings)
                    manifest.AppendLine($"  - {w}");
            }

            File.WriteAllText(Path.Combine(stageDir, "manifest.txt"), manifest.ToString(), Encoding.UTF8);
            included.Add("manifest.txt");

            var targetDir = Path.GetDirectoryName(fullZipPath);
            if (!string.IsNullOrWhiteSpace(targetDir))
                Directory.CreateDirectory(targetDir);

            ZipFile.CreateFromDirectory(stageDir, tempZip, CompressionLevel.Optimal, includeBaseDirectory: false);
            File.Move(tempZip, fullZipPath, overwrite: true);

            return new DiagnosticsBundleResult(true, "", fullZipPath, included, warnings);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException
                                       or System.Security.SecurityException or NotSupportedException)
        {
            return new DiagnosticsBundleResult(false, ex.Message, fullZipPath, included, warnings);
        }
        finally
        {
            try
            {
                if (Directory.Exists(stageDir))
                    Directory.Delete(stageDir, recursive: true);
            }
            catch
            {
                // Best-effort cleanup of temp staging folder.
            }

            try
            {
                if (File.Exists(tempZip))
                    File.Delete(tempZip);
            }
            catch
            {
                // Best-effort cleanup of temp zip.
            }
        }
    }
}
