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
                instructions.AppendLine($"{AppInfo.ProductName} Portable Website Snapshot — {spec.SiteName}");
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
                instructions.AppendLine($"  2. Import any .pfx in certificates/ via {AppInfo.ProductName} -> 3-Step Certificate Wizard.");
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

    public sealed record SiteSnapshotInspectResult(
        bool Ok,
        SiteSnapshotSpec? Spec,
        IReadOnlyList<string> BundledPfxNames,
        int ContentFileCount,
        int HashRecordCount,
        string Error);

    public sealed record SiteSnapshotRestoreResult(
        bool Ok,
        int ExtractedFiles,
        int VerifiedHashes,
        int ImportedCerts,
        string Summary,
        string Error);

    public static SiteSnapshotInspectResult InspectPackage(string zipPath)
    {
        if (string.IsNullOrWhiteSpace(zipPath) || !File.Exists(zipPath))
            return new SiteSnapshotInspectResult(false, null, Array.Empty<string>(), 0, 0, "Selected snapshot .zip file was not found.");

        try
        {
            using var archive = ZipFile.OpenRead(zipPath);
            var manifestEntry = archive.GetEntry("site-manifest.json");
            if (manifestEntry is null)
                return new SiteSnapshotInspectResult(false, null, Array.Empty<string>(), 0, 0, "Invalid website snapshot: site-manifest.json is missing.");

            SiteSnapshotSpec? spec;
            using (var ms = new StreamReader(manifestEntry.Open(), Encoding.UTF8))
                spec = JsonSerializer.Deserialize<SiteSnapshotSpec>(ms.ReadToEnd());

            if (spec is null || string.IsNullOrWhiteSpace(spec.SiteName))
                return new SiteSnapshotInspectResult(false, null, Array.Empty<string>(), 0, 0, "Invalid site-manifest.json inside snapshot.");

            var pfxs = archive.Entries
                .Where(e => e.FullName.StartsWith("certificates/", StringComparison.OrdinalIgnoreCase) &&
                            e.FullName.EndsWith(".pfx", StringComparison.OrdinalIgnoreCase))
                .Select(e => e.Name)
                .ToList();

            var contentCount = archive.Entries.Count(e =>
                e.FullName.StartsWith("content/", StringComparison.OrdinalIgnoreCase) &&
                !string.IsNullOrEmpty(e.Name));

            var hashCount = 0;
            var hashEntry = archive.GetEntry("content-hashes.csv");
            if (hashEntry is not null)
            {
                using var hr = new StreamReader(hashEntry.Open(), Encoding.UTF8);
                while (hr.ReadLine() is not null) hashCount++;
                if (hashCount > 0) hashCount--;
            }

            return new SiteSnapshotInspectResult(true, spec, pfxs, contentCount, hashCount, "");
        }
        catch (Exception ex) when (ex is InvalidDataException or JsonException or IOException or UnauthorizedAccessException)
        {
            return new SiteSnapshotInspectResult(false, null, Array.Empty<string>(), 0, 0, $"Could not read snapshot archive: {ex.Message}");
        }
    }

    public static SiteSnapshotRestoreResult RestorePackageFiles(
        string zipPath,
        string targetPhysicalPath,
        bool overwriteExisting = true,
        bool verifyHashes = true)
    {
        if (string.IsNullOrWhiteSpace(targetPhysicalPath))
            return new SiteSnapshotRestoreResult(false, 0, 0, 0, "", "Choose a target website folder on disk.");

        var inspect = InspectPackage(zipPath);
        if (!inspect.Ok || inspect.Spec is null)
            return new SiteSnapshotRestoreResult(false, 0, 0, 0, "", inspect.Error);

        var destRoot = Path.GetFullPath(Environment.ExpandEnvironmentVariables(targetPhysicalPath.Trim()));
        Directory.CreateDirectory(destRoot);
        var fullRootPrefix = destRoot.EndsWith(Path.DirectorySeparatorChar) ? destRoot : destRoot + Path.DirectorySeparatorChar;

        try
        {
            using var archive = ZipFile.OpenRead(zipPath);
            var expectedHashes = ReadContentHashMap(archive);
            var extracted = 0;
            var verified = 0;

            foreach (var entry in archive.Entries)
            {
                if (!entry.FullName.StartsWith("content/", StringComparison.OrdinalIgnoreCase) || string.IsNullOrEmpty(entry.Name))
                    continue;

                var rel = entry.FullName["content/".Length..].Replace('/', Path.DirectorySeparatorChar);
                var candidatePath = Path.GetFullPath(Path.Combine(destRoot, rel));
                if (!candidatePath.StartsWith(fullRootPrefix, StringComparison.OrdinalIgnoreCase))
                    return new SiteSnapshotRestoreResult(false, extracted, verified, 0, "", $"Blocked unsafe path traversal entry '{entry.FullName}'.");

                if (File.Exists(candidatePath) && !overwriteExisting)
                    return new SiteSnapshotRestoreResult(false, extracted, verified, 0, "", $"Destination file already exists: {candidatePath}");

                var parent = Path.GetDirectoryName(candidatePath);
                if (!string.IsNullOrWhiteSpace(parent))
                    Directory.CreateDirectory(parent);

                using (var src = entry.Open())
                using (var dst = File.Create(candidatePath))
                    src.CopyTo(dst);

                extracted++;

                var normRel = entry.FullName["content/".Length..].Replace('\\', '/');
                if (verifyHashes && expectedHashes.TryGetValue(normRel, out var expectedSha) &&
                    expectedSha.Length == 64)
                {
                    using var verifyFs = File.OpenRead(candidatePath);
                    var actualSha = Convert.ToHexString(SHA256.HashData(verifyFs));
                    if (!string.Equals(actualSha, expectedSha, StringComparison.OrdinalIgnoreCase))
                    {
                        return new SiteSnapshotRestoreResult(
                            false, extracted, verified, 0, "",
                            $"SHA-256 verification failed for '{normRel}': expected {expectedSha}, got {actualSha}.");
                    }
                    verified++;
                }
            }

            if (archive.GetEntry("web.config") is { } wcEntry)
            {
                var wcDest = Path.Combine(destRoot, "web.config");
                if (!File.Exists(wcDest) || overwriteExisting)
                {
                    using var src = wcEntry.Open();
                    using var dst = File.Create(wcDest);
                    src.CopyTo(dst);
                }
            }

            var msg = $"Extracted {extracted} file(s) to '{destRoot}' ({verified} SHA-256 hash check(s) verified).";
            return new SiteSnapshotRestoreResult(true, extracted, verified, 0, msg, "");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidDataException)
        {
            return new SiteSnapshotRestoreResult(false, 0, 0, 0, "", $"Restore failed: {ex.Message}");
        }
    }

    public static SiteSnapshotRestoreResult RestoreAndProvisionIis(
        string zipPath,
        string targetSiteName,
        string targetPhysicalPath,
        string? pfxPassword,
        bool overwriteExistingFiles,
        BackupService backup)
    {
        var inspect = InspectPackage(zipPath);
        if (!inspect.Ok || inspect.Spec is null)
            return new SiteSnapshotRestoreResult(false, 0, 0, 0, "", inspect.Error);

        var filesRes = RestorePackageFiles(zipPath, targetPhysicalPath, overwriteExistingFiles, verifyHashes: true);
        if (!filesRes.Ok)
            return filesRes;

        var spec = inspect.Spec;
        var finalSiteName = string.IsNullOrWhiteSpace(targetSiteName) ? spec.SiteName : targetSiteName.Trim();
        var physPath = Path.GetFullPath(Environment.ExpandEnvironmentVariables(targetPhysicalPath.Trim()));
        var importedCerts = 0;

        try
        {
            var importedThumbprints = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            using (var archive = ZipFile.OpenRead(zipPath))
            {
                foreach (var entry in archive.Entries.Where(e =>
                             e.FullName.StartsWith("certificates/", StringComparison.OrdinalIgnoreCase) &&
                             e.FullName.EndsWith(".pfx", StringComparison.OrdinalIgnoreCase)))
                {
                    if (string.IsNullOrEmpty(pfxPassword))
                        continue;

                    using var ms = new MemoryStream();
                    using (var es = entry.Open()) es.CopyTo(ms);
                    using var cert = X509CertificateLoader.LoadPkcs12(
                        ms.ToArray(),
                        pfxPassword,
                        X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.PersistKeySet);
                    using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
                    store.Open(OpenFlags.ReadWrite);
                    store.Add(cert);
                    if (!string.IsNullOrWhiteSpace(cert.Thumbprint))
                        importedThumbprints.Add(IisService.Normalize(cert.Thumbprint));
                    importedCerts++;
                }
            }

            using (var manager = new ServerManager())
            {
                var poolName = string.IsNullOrWhiteSpace(spec.AppPoolName) ? finalSiteName : spec.AppPoolName;
                var pool = manager.ApplicationPools.FirstOrDefault(p => string.Equals(p.Name, poolName, StringComparison.OrdinalIgnoreCase));
                if (pool is null)
                {
                    pool = manager.ApplicationPools.Add(poolName);
                    if (!string.IsNullOrWhiteSpace(spec.ManagedRuntimeVersion))
                        pool.ManagedRuntimeVersion = spec.ManagedRuntimeVersion;
                    if (Enum.TryParse<ManagedPipelineMode>(spec.ManagedPipelineMode, true, out var pipe))
                        pool.ManagedPipelineMode = pipe;
                }

                var site = manager.Sites.FirstOrDefault(s => string.Equals(s.Name, finalSiteName, StringComparison.OrdinalIgnoreCase));
                if (site is null)
                {
                    var first = spec.Bindings.Count > 0 ? spec.Bindings[0] : new SiteSnapshotBinding("http", "*:80:", 0, "", "");
                    site = manager.Sites.Add(finalSiteName, first.Protocol, first.BindingInformation, physPath);
                    site.ApplicationDefaults.ApplicationPoolName = pool.Name;
                    site.Applications["/"].ApplicationPoolName = pool.Name;
                    site.Bindings.Clear();
                }
                else
                {
                    site.Applications["/"].VirtualDirectories["/"].PhysicalPath = physPath;
                    site.Applications["/"].ApplicationPoolName = pool.Name;
                }

                foreach (var b in spec.Bindings)
                {
                    var existing = site.Bindings.FirstOrDefault(eb =>
                        string.Equals(eb.Protocol, b.Protocol, StringComparison.OrdinalIgnoreCase) &&
                        string.Equals(eb.BindingInformation, b.BindingInformation, StringComparison.OrdinalIgnoreCase));
                    if (existing is not null)
                        continue;

                    if (string.Equals(b.Protocol, "https", StringComparison.OrdinalIgnoreCase) &&
                        !string.IsNullOrWhiteSpace(b.CertificateThumbprint) &&
                        (b.SslFlags & 2) == 0)
                    {
                        var normThumb = IisService.Normalize(b.CertificateThumbprint);
                        var storeName = string.IsNullOrWhiteSpace(b.CertificateStore) ? "My" : b.CertificateStore;
                        using var foundCert = IisService.FindCertificate(normThumb, storeName);
                        if (foundCert is not null)
                        {
                            var added = site.Bindings.Add(b.BindingInformation, Convert.FromHexString(normThumb), storeName, (SslFlags)b.SslFlags);
                            _ = added;
                            continue;
                        }
                    }

                    var plainAdded = site.Bindings.Add(b.BindingInformation, b.Protocol);
                    if (b.SslFlags != 0)
                        plainAdded.SslFlags = (SslFlags)b.SslFlags;
                }

                manager.CommitChanges();
            }

            _ = backup.CreateCcsSnapshot(new CcsService().ReadState(), $"Site snapshot restore {finalSiteName}", BackupService.ProposeCcsSnapshotFileName());
            var summary = $"{filesRes.Summary} Provisioned IIS site '{finalSiteName}' ({spec.Bindings.Count} binding(s), {importedCerts} PFX cert(s) imported).";
            ChangeJournalService.Record("Website snapshot restore", finalSiteName, summary, "Verified SHA-256 hashes & committed IIS config.", true);
            return new SiteSnapshotRestoreResult(true, filesRes.ExtractedFiles, filesRes.VerifiedHashes, importedCerts, summary, "");
        }
        catch (Exception ex)
        {
            ChangeJournalService.Record("Website snapshot restore", finalSiteName, ex.Message, "Failed.", false);
            return new SiteSnapshotRestoreResult(false, filesRes.ExtractedFiles, filesRes.VerifiedHashes, importedCerts, "", $"Provisioning failed: {ex.Message}");
        }
    }

    private static Dictionary<string, string> ReadContentHashMap(ZipArchive archive)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var hashEntry = archive.GetEntry("content-hashes.csv");
        if (hashEntry is null)
            return map;

        using var reader = new StreamReader(hashEntry.Open(), Encoding.UTF8);
        var firstLine = true;
        while (reader.ReadLine() is { } line)
        {
            if (firstLine)
            {
                firstLine = false;
                continue;
            }
            if (string.IsNullOrWhiteSpace(line)) continue;
            var lastComma = line.LastIndexOf(',');
            var prevComma = lastComma > 0 ? line.LastIndexOf(',', lastComma - 1) : -1;
            if (prevComma <= 0) continue;

            var rel = line[..prevComma].Trim().Trim('"').Replace("\"\"", "\"");
            var sha = line[(lastComma + 1)..].Trim();
            if (rel.Length > 0 && sha.Length == 64)
                map[rel] = sha;
        }
        return map;
    }
}
