using System.IO.Compression;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using Microsoft.Web.Administration;

namespace MicronIISSSLManager.Services;

public sealed record SiteSnapshotBinding(
    string Protocol,
    string BindingInformation,
    int SslFlags,
    string CertificateThumbprint,
    string CertificateStore);

public sealed record SiteSnapshotSpec(
    string MachineName,
    DateTimeOffset CapturedUtc,
    string SiteName,
    long SiteId,
    string AppPoolName,
    string ManagedRuntimeVersion,
    string ManagedPipelineMode,
    string PhysicalPath,
    IReadOnlyList<SiteSnapshotBinding> Bindings);

public sealed record SiteSnapshotExportResult(
    bool Ok,
    string ZipPath,
    int FileCount,
    int IncludedCerts,
    string Summary,
    string Error);

/// <summary>
/// Packages a complete portable IIS website snapshot into a single <c>.zip</c> archive:
/// IIS site/AppPool/binding metadata (<c>site-manifest.json</c>), <c>web.config</c>,
/// SHA-256 file inventory (<c>content-hashes.csv</c>), site files, optional passphrase-protected
/// PFX certificates, and plain-English restore instructions. Pure C# with zero PowerShell.
/// </summary>
public static class SiteSnapshotService
{
    private static readonly JsonSerializerOptions JsonIndented = new() { WriteIndented = true };

    public static (bool Ok, SiteSnapshotSpec? Spec, string Error) CaptureLiveSite(string siteName)
    {
        if (string.IsNullOrWhiteSpace(siteName))
            return (false, null, "Choose a website name first.");

        try
        {
            using var manager = new ServerManager();
            var site = manager.Sites.FirstOrDefault(s =>
                string.Equals(s.Name, siteName.Trim(), StringComparison.OrdinalIgnoreCase));
            if (site is null)
                return (false, null, $"Website '{siteName}' was not found in IIS.");

            var rootApp = site.Applications["/"];
            var appPoolName = rootApp?.ApplicationPoolName ?? "";
            var pool = manager.ApplicationPools.FirstOrDefault(p =>
                string.Equals(p.Name, appPoolName, StringComparison.OrdinalIgnoreCase));
            var physicalPath = Environment.ExpandEnvironmentVariables(
                rootApp?.VirtualDirectories["/"]?.PhysicalPath ?? "");

            var bindings = site.Bindings.Select(b => new SiteSnapshotBinding(
                b.Protocol ?? "",
                b.BindingInformation ?? "",
                (int)b.SslFlags,
                b.CertificateHash is { Length: > 0 } h ? Convert.ToHexString(h) : "",
                b.CertificateStoreName ?? "")).ToList();

            var spec = new SiteSnapshotSpec(
                Environment.MachineName,
                DateTimeOffset.UtcNow,
                site.Name,
                site.Id,
                appPoolName,
                pool?.ManagedRuntimeVersion ?? "",
                pool?.ManagedPipelineMode.ToString() ?? "",
                physicalPath,
                bindings);

            return (true, spec, "");
        }
        catch (Exception ex)
        {
            return (false, null, $"Could not read IIS website '{siteName}': {ex.Message}");
        }
    }

    public static SiteSnapshotExportResult ExportPackage(
        SiteSnapshotSpec spec,
        string destinationZipPath,
        bool includeSiteFiles = true,
        string? certificatePfxPassword = null)
    {
        if (string.IsNullOrWhiteSpace(destinationZipPath))
            return new SiteSnapshotExportResult(false, "", 0, 0, "", "Choose a destination .zip path.");

        var fullZipPath = Path.GetFullPath(destinationZipPath.Trim());
        var zipDir = Path.GetDirectoryName(fullZipPath);
        if (!string.IsNullOrWhiteSpace(zipDir))
            Directory.CreateDirectory(zipDir);

        var tempZip = Path.Combine(Path.GetTempPath(), $"micron-site-snap-{Guid.NewGuid():N}.zip");

        try
        {
            var fileCount = 0;
            var certCount = 0;

            using (var archive = ZipFile.Open(tempZip, ZipArchiveMode.Create))
            {
                AddTextEntry(archive, "site-manifest.json", JsonSerializer.Serialize(spec, JsonIndented));

                var physRoot = string.IsNullOrWhiteSpace(spec.PhysicalPath)
                    ? ""
                    : Environment.ExpandEnvironmentVariables(spec.PhysicalPath.Trim());

                if (physRoot.Length > 0 && Directory.Exists(physRoot))
                {
                    var hashes = new StringBuilder();
                    hashes.AppendLine("RelativePath,SizeBytes,Sha256");

                    var enumOptions = new EnumerationOptions
                    {
                        RecurseSubdirectories = true,
                        IgnoreInaccessible = true,
                        AttributesToSkip = FileAttributes.ReparsePoint
                    };

                    foreach (var file in Directory.EnumerateFiles(physRoot, "*", enumOptions))
                    {
                        if (string.Equals(Path.GetFullPath(file), fullZipPath, StringComparison.OrdinalIgnoreCase))
                            continue;

                        var rel = Path.GetRelativePath(physRoot, file).Replace('\\', '/');
                        try
                        {
                            var info = new FileInfo(file);
                            using var fs = File.OpenRead(file);
                            var sha = Convert.ToHexString(SHA256.HashData(fs));
                            hashes.AppendLine($"\"{rel.Replace("\"", "\"\"")}\",{info.Length},{sha}");

                            if (includeSiteFiles)
                            {
                                archive.CreateEntryFromFile(file, $"content/{rel}", CompressionLevel.Optimal);
                                fileCount++;
                            }
                        }
                        catch
                        {
                            hashes.AppendLine($"\"{rel.Replace("\"", "\"\"")}\",-1,UNREADABLE");
                        }
                    }

                    AddTextEntry(archive, "content-hashes.csv", hashes.ToString());

                    var webConfig = Path.Combine(physRoot, "web.config");
                    if (File.Exists(webConfig))
                        archive.CreateEntryFromFile(webConfig, "web.config", CompressionLevel.Optimal);
                }

                if (!string.IsNullOrEmpty(certificatePfxPassword))
                {
                    var exported = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    foreach (var b in spec.Bindings)
                    {
                        var thumb = IisService.Normalize(b.CertificateThumbprint);
                        if (thumb.Length == 0 || !exported.Add(thumb))
                            continue;

                        using var cert = IisService.FindCertificate(thumb, string.IsNullOrWhiteSpace(b.CertificateStore) ? "My" : b.CertificateStore);
                        if (cert is null || !cert.HasPrivateKey)
                            continue;

                        try
                        {
                            var pfxBytes = cert.Export(X509ContentType.Pfx, certificatePfxPassword);
                            var entry = archive.CreateEntry($"certificates/{thumb}.pfx", CompressionLevel.Optimal);
                            using var es = entry.Open();
                            es.Write(pfxBytes, 0, pfxBytes.Length);
                            certCount++;
                        }
                        catch
                        {
                            // Skip non-exportable private keys gracefully.
                        }
                    }
                }

                var instructions = new StringBuilder();
                instructions.AppendLine($"MICRO-ISS-Manager Portable Website Snapshot — {spec.SiteName}");
                instructions.AppendLine($"Captured UTC: {spec.CapturedUtc:O} from {spec.MachineName}");
                instructions.AppendLine($"AppPool: {spec.AppPoolName} (Runtime={spec.ManagedRuntimeVersion}, Pipeline={spec.ManagedPipelineMode})");
                instructions.AppendLine($"Original Physical Path: {spec.PhysicalPath}");
                instructions.AppendLine();
                instructions.AppendLine("Bindings:");
                foreach (var b in spec.Bindings)
                    instructions.AppendLine($"  - {b.Protocol} {b.BindingInformation} (SslFlags={b.SslFlags}, Cert={b.CertificateThumbprint})");
                instructions.AppendLine();
                instructions.AppendLine("Restore / Clone Steps on Destination Server:");
                instructions.AppendLine("  1. Extract content/ to the destination website folder (verify SHA-256 against content-hashes.csv).");
                instructions.AppendLine("  2. Import any .pfx in certificates/ via MICRO-ISS-Manager -> 3-Step Certificate Wizard.");
                instructions.AppendLine("  3. Create matching site/bindings in IIS and attach the certificate cleanly.");
                AddTextEntry(archive, "RESTORE-INSTRUCTIONS.txt", instructions.ToString());
            }

            File.Move(tempZip, fullZipPath, overwrite: true);
            var summary = $"Packaged website '{spec.SiteName}' ({fileCount} content file(s), {certCount} PFX cert(s), manifest & SHA-256 hashes) into {fullZipPath}.";
            ChangeJournalService.Record("Website snapshot export", spec.SiteName, summary, "Archive created cleanly.", true);
            return new SiteSnapshotExportResult(true, fullZipPath, fileCount, certCount, summary, "");
        }
        catch (Exception ex)
        {
            return new SiteSnapshotExportResult(false, fullZipPath, 0, 0, "", ex.Message);
        }
        finally
        {
            if (File.Exists(tempZip))
                File.Delete(tempZip);
        }
    }

    private static void AddTextEntry(ZipArchive archive, string entryName, string content)
    {
        var entry = archive.CreateEntry(entryName, CompressionLevel.Optimal);
        using var writer = new StreamWriter(entry.Open(), new UTF8Encoding(false));
        writer.Write(content);
    }
}
