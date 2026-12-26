using System.Text.Json;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

/// <summary>
/// Writes the pre-assignment backup record and reads those records back so a single binding can
/// be rolled back without restoring the whole applicationHost.config. It also snapshots the central
/// certificate store configuration before a global CCS change; those snapshots are records only.
/// </summary>
public sealed class BackupService
{
    /// <summary>Version 2 adds the HTTP.sys mapping that the binding depended on.</summary>
    private const int CurrentVersion = 2;

    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true
    };

    private readonly string _backupFolder;
    private readonly string _configPath;

    public BackupService(string? backupFolder = null, string? applicationHostConfigPath = null)
    {
        _backupFolder = backupFolder ?? DefaultBackupFolder;
        _configPath = applicationHostConfigPath ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            "System32",
            "inetsrv",
            "config",
            "applicationHost.config");
    }

    public static string DefaultBackupFolder => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "MICRON",
        "IIS-SSL-Manager",
        "Backups");

    public string BackupFolder => _backupFolder;

    public BindingBackupRecord CreateBackup(
        BindingRecord binding,
        byte[]? previousHash,
        string previousStore,
        int sslFlags,
        HttpSysSslMapping? previousMapping = null,
        string action = BindingBackupActions.CertificateAssignment)
    {
        Directory.CreateDirectory(_backupFolder);

        if (!File.Exists(_configPath))
            throw new FileNotFoundException(
                "IIS applicationHost.config was not found. Backup cannot be created.",
                _configPath);

        var timestamp = DateTime.Now.ToString("yyyyMMdd-HHmmss-fff");
        var uniqueId = Guid.NewGuid().ToString("N")[..8];
        var filePrefix = $"binding-{timestamp}-{uniqueId}";

        var configCopy = Path.Combine(_backupFolder, $"{filePrefix}-applicationHost.config");
        var jsonPath = Path.Combine(_backupFolder, $"{filePrefix}.json");

        var file = new BackupFile
        {
            BackupVersion = CurrentVersion,
            CreatedLocal = DateTime.Now,
            CreatedUtc = DateTime.UtcNow,
            SiteName = binding.SiteName,
            SiteId = binding.SiteId,
            Protocol = binding.Protocol,
            BindingInformation = binding.BindingInformation,
            PreviousThumbprint = previousHash is { Length: > 0 }
                ? Convert.ToHexString(previousHash)
                : "",
            PreviousStore = previousStore,
            SslFlags = sslFlags,
            Action = action,
            MappingKey = previousMapping?.Key ?? "",
            PreviousMappingThumbprint = previousMapping?.CertificateThumbprint ?? "",
            PreviousMappingStore = previousMapping?.StoreName ?? "",
            PreviousMappingApplicationId = previousMapping?.ApplicationId ?? "",
            ApplicationHostConfigBackup = configCopy
        };

        try
        {
            // Preserve the original IIS configuration as a recovery reference and read the copy
            // back, so a record never points at a broken or partial backup.
            var sourceBytes = File.ReadAllBytes(_configPath);
            File.WriteAllBytes(configCopy, sourceBytes);
            if (!sourceBytes.AsSpan().SequenceEqual(File.ReadAllBytes(configCopy)))
                throw new IOException($"The backup copy {configCopy} did not match applicationHost.config when read back.");

            File.WriteAllText(jsonPath, JsonSerializer.Serialize(file, SerializerOptions));

            return ToRecord(jsonPath, file, configCopy);
        }
        catch
        {
            if (File.Exists(jsonPath))
                File.Delete(jsonPath);

            if (File.Exists(configCopy))
                File.Delete(configCopy);

            throw;
        }
    }

    /// <summary>Proposed file name for the next CCS snapshot, shown in the confirmation first.</summary>
    public static string ProposeCcsSnapshotFileName() =>
        $"ccs-{DateTime.Now:yyyyMMdd-HHmmss-fff}-{Guid.NewGuid().ToString("N")[..8]}.json";

    /// <summary>
    /// Saves the current CCS configuration before a global change. Passwords are stored as presence
    /// flags only, never as values.
    /// </summary>
    public CcsBackupRecord CreateCcsSnapshot(CcsState state, string action, string fileName)
    {
        if (fileName.Length == 0 || Path.GetFileName(fileName) != fileName ||
            !fileName.StartsWith("ccs-", StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("The snapshot file name must be a plain ccs-*.json name.", nameof(fileName));
        }

        Directory.CreateDirectory(_backupFolder);

        var path = Path.Combine(_backupFolder, fileName);
        var file = new CcsSnapshotFile
        {
            BackupVersion = 1,
            CreatedLocal = DateTime.Now,
            CreatedUtc = DateTime.UtcNow,
            Action = action,
            Availability = state.Availability.ToString(),
            StorePath = state.StorePath,
            IdentityName = state.IdentityName,
            HasSharePassword = state.HasSharePassword,
            HasPrivateKeyPassword = state.HasPrivateKeyPassword,
            Source = state.Source
        };

        File.WriteAllText(path, JsonSerializer.Serialize(file, SerializerOptions));

        return new CcsBackupRecord
        {
            FilePath = path,
            CreatedLocal = file.CreatedLocal,
            CreatedUtc = file.CreatedUtc,
            Action = file.Action,
            Availability = file.Availability,
            StorePath = file.StorePath,
            IdentityName = file.IdentityName,
            HasSharePassword = file.HasSharePassword,
            HasPrivateKeyPassword = file.HasPrivateKeyPassword,
            Source = file.Source
        };
    }

    /// <summary>Reads the CCS configuration snapshots, newest first.</summary>
    public IReadOnlyList<CcsBackupRecord> GetCcsSnapshots() => GetCcsSnapshots(out _);

    public IReadOnlyList<CcsBackupRecord> GetCcsSnapshots(out IReadOnlyList<string> warnings)
    {
        var readWarnings = new List<string>();
        warnings = readWarnings;
        var records = new List<CcsBackupRecord>();

        try
        {
            foreach (var path in Directory.EnumerateFiles(_backupFolder, "ccs-*.json"))
            {
                try
                {
                    var file = JsonSerializer.Deserialize<CcsSnapshotFile>(File.ReadAllText(path), SerializerOptions);
                    if (file is null)
                    {
                        readWarnings.Add($"{Path.GetFileName(path)} contains no CCS snapshot and was skipped.");
                        continue;
                    }

                    records.Add(new CcsBackupRecord
                    {
                        FilePath = path,
                        CreatedLocal = file.CreatedLocal,
                        CreatedUtc = file.CreatedUtc,
                        Action = file.Action,
                        Availability = file.Availability,
                        StorePath = file.StorePath,
                        IdentityName = file.IdentityName,
                        HasSharePassword = file.HasSharePassword,
                        HasPrivateKeyPassword = file.HasPrivateKeyPassword,
                        Source = file.Source
                    });
                }
                catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
                {
                    readWarnings.Add($"Could not read CCS snapshot {Path.GetFileName(path)}: {ex.Message}");
                }
            }
        }
        catch (DirectoryNotFoundException)
        {
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            readWarnings.Add($"Could not list CCS snapshots in {_backupFolder}: {ex.Message}");
        }

        return records.OrderByDescending(r => r.CreatedUtc).ToList();
    }

    /// <summary>
    /// Records and copies a CCS store file before it is replaced, so the previous file can be put back.
    /// A rename also records the name it created, which the restore removes.
    /// </summary>
    public CcsFileBackupRecord CreateCcsFileBackup(
        string storePath,
        string fileName,
        string action,
        string previousThumbprint,
        string previousExpiry,
        byte[]? previousBytes,
        string newThumbprint,
        string newExpiry,
        string newFileName = "")
    {
        Directory.CreateDirectory(_backupFolder);

        var timestamp = DateTime.Now.ToString("yyyyMMdd-HHmmss-fff");
        var uniqueId = Guid.NewGuid().ToString("N")[..8];
        var prefix = $"ccsfile-{timestamp}-{uniqueId}";
        var jsonPath = Path.Combine(_backupFolder, $"{prefix}.json");
        var copyPath = "";

        var file = new CcsFileBackupFile
        {
            BackupVersion = 1,
            CreatedLocal = DateTime.Now,
            CreatedUtc = DateTime.UtcNow,
            Action = action,
            StorePath = storePath,
            FileName = fileName,
            PreviousThumbprint = previousThumbprint,
            PreviousExpiry = previousExpiry,
            NewThumbprint = newThumbprint,
            NewExpiry = newExpiry,
            NewFileName = newFileName
        };

        try
        {
            if (previousBytes is { Length: > 0 })
            {
                var safeFileName = Path.GetFileName(fileName);
                copyPath = Path.Combine(_backupFolder, $"{prefix}-{safeFileName}");
                File.WriteAllBytes(copyPath, previousBytes);
                file.PreviousBackupPath = copyPath;
            }

            File.WriteAllText(jsonPath, JsonSerializer.Serialize(file, SerializerOptions));

            return ToRecord(jsonPath, file);
        }
        catch
        {
            if (File.Exists(jsonPath))
                File.Delete(jsonPath);

            if (copyPath.Length > 0 && File.Exists(copyPath))
                File.Delete(copyPath);

            throw;
        }
    }

    /// <summary>Reads the CCS store-file backups, newest first.</summary>
    public IReadOnlyList<CcsFileBackupRecord> GetCcsFileBackups() => GetCcsFileBackups(out _);

    public IReadOnlyList<CcsFileBackupRecord> GetCcsFileBackups(out IReadOnlyList<string> warnings)
    {
        var readWarnings = new List<string>();
        warnings = readWarnings;
        var records = new List<CcsFileBackupRecord>();

        try
        {
            foreach (var path in Directory.EnumerateFiles(_backupFolder, "ccsfile-*.json"))
            {
                try
                {
                    var file = JsonSerializer.Deserialize<CcsFileBackupFile>(File.ReadAllText(path), SerializerOptions);
                    if (file is null)
                    {
                        readWarnings.Add($"{Path.GetFileName(path)} contains no CCS file backup and was skipped.");
                        continue;
                    }

                    records.Add(ToRecord(path, file));
                }
                catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
                {
                    readWarnings.Add($"Could not read CCS file backup {Path.GetFileName(path)}: {ex.Message}");
                }
            }
        }
        catch (DirectoryNotFoundException)
        {
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            readWarnings.Add($"Could not list CCS file backups in {_backupFolder}: {ex.Message}");
        }

        return records.OrderByDescending(r => r.CreatedUtc).ToList();
    }

    private static CcsFileBackupRecord ToRecord(string jsonPath, CcsFileBackupFile file) =>
        new()
        {
            FilePath = jsonPath,
            CreatedLocal = file.CreatedLocal,
            CreatedUtc = file.CreatedUtc,
            Action = file.Action,
            StorePath = file.StorePath,
            FileName = file.FileName,
            PreviousThumbprint = file.PreviousThumbprint,
            PreviousExpiry = file.PreviousExpiry,
            PreviousBackupPath = file.PreviousBackupPath,
            NewThumbprint = file.NewThumbprint,
            NewExpiry = file.NewExpiry,
            NewFileName = file.NewFileName
        };

    /// <summary>
    /// Reads every backup record in the folder, newest first. A malformed or locked record is
    /// skipped so one bad file cannot hide the rest; skipped records are reported as warnings.
    /// </summary>
    public IReadOnlyList<BindingBackupRecord> GetBackups() => GetBackups(out _);

    public IReadOnlyList<BindingBackupRecord> GetBackups(out IReadOnlyList<string> warnings)
    {
        var readWarnings = new List<string>();
        warnings = readWarnings;
        var records = new List<BindingBackupRecord>();

        try
        {
            foreach (var path in Directory.EnumerateFiles(_backupFolder, "*.json"))
            {
                // CCS configuration snapshots, store-file backups, and removed-cert metadata share the
                // folder (or sibling metadata) but are not binding backups.
                var name = Path.GetFileName(path);
                if (name.StartsWith("ccs-", StringComparison.OrdinalIgnoreCase) ||
                    name.StartsWith("ccsfile-", StringComparison.OrdinalIgnoreCase) ||
                    name.StartsWith("webconfig-", StringComparison.OrdinalIgnoreCase) ||
                    name.StartsWith("removedcert-", StringComparison.OrdinalIgnoreCase) ||
                    name.Equals("settings.json", StringComparison.OrdinalIgnoreCase))
                    continue;

                try
                {
                    var file = JsonSerializer.Deserialize<BackupFile>(File.ReadAllText(path), SerializerOptions);
                    if (file is null)
                    {
                        readWarnings.Add($"{name} contains no binding backup and was skipped.");
                        continue;
                    }

                    records.Add(ToRecord(
                        path,
                        file,
                        string.IsNullOrWhiteSpace(file.ApplicationHostConfigBackup)
                            ? ""
                            : file.ApplicationHostConfigBackup));
                }
                catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
                {
                    readWarnings.Add($"Could not read binding backup {name}: {ex.Message}");
                }
            }
        }
        catch (DirectoryNotFoundException)
        {
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            readWarnings.Add($"Could not list binding backups in {_backupFolder}: {ex.Message}");
        }

        return records
            .OrderByDescending(r => r.CreatedUtc)
            .ThenBy(r => r.BindingInformation, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    /// <summary>
    /// Checks whether each binding backup and CCS store-file backup still has its prerequisite
    /// artifacts (certificate with private key in the machine store, or copied PFX backup file).
    /// </summary>
    public static void EvaluateHealth(
        IEnumerable<BindingBackupRecord> bindingBackups,
        IEnumerable<CcsFileBackupRecord> ccsFileBackups)
    {
        var storeIndex = new Dictionary<string, Dictionary<string, bool>>(StringComparer.OrdinalIgnoreCase);

        Dictionary<string, bool> LoadStoreIndex(string storeName)
        {
            if (storeIndex.TryGetValue(storeName, out var existing))
                return existing;

            var map = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            try
            {
                using var store = new System.Security.Cryptography.X509Certificates.X509Store(
                    storeName,
                    System.Security.Cryptography.X509Certificates.StoreLocation.LocalMachine);
                store.Open(System.Security.Cryptography.X509Certificates.OpenFlags.ReadOnly);
                foreach (var cert in store.Certificates)
                {
                    using (cert)
                    {
                        var key = IisService.Normalize(cert.Thumbprint);
                        if (!map.TryGetValue(key, out var hasKey) || !hasKey)
                            map[key] = cert.HasPrivateKey;
                    }
                }
            }
            catch
            {
                // Leave map empty if store cannot be opened; backups report Missing cert.
            }

            storeIndex[storeName] = map;
            return map;
        }

        foreach (var b in bindingBackups)
        {
            if (string.IsNullOrWhiteSpace(b.PreviousThumbprint))
            {
                b.Restorable = b.Action switch
                {
                    BindingBackupActions.RemoveBinding => "Ready (adds the binding back)",
                    BindingBackupActions.CreateBinding => "Ready (removes the added binding)",
                    BindingBackupActions.CertificateAssignment => string.IsNullOrWhiteSpace(b.MappingKey)
                        ? "Nothing to restore (no previous certificate recorded)"
                        : string.IsNullOrWhiteSpace(b.PreviousMappingThumbprint)
                            ? "Mapping-only / CCS record"
                            : "Ready (HTTP.sys mapping)",
                    _ => "Nothing to restore (older record, no previous state)"
                };
                continue;
            }

            var store = string.IsNullOrWhiteSpace(b.PreviousStore) ? "My" : b.PreviousStore;
            var index = LoadStoreIndex(store);
            var normalized = IisService.Normalize(b.PreviousThumbprint);
            if (!index.TryGetValue(normalized, out var hasPrivateKey))
                b.Restorable = $"Missing cert in LocalMachine\\{store}";
            else if (!hasPrivateKey)
                b.Restorable = "Cert missing private key";
            else
                b.Restorable = "Ready";
        }

        foreach (var f in ccsFileBackups)
        {
            if (f.PreviousBackupPath.Length == 0)
            {
                f.Restorable = "Ready (removes created file)";
                continue;
            }

            f.Restorable = File.Exists(f.PreviousBackupPath)
                ? "Ready"
                : "Missing backup file copy";
        }
    }

    public sealed record PruneResult(int RemovedRecords, int RemovedFiles, long FreedBytes);

    /// <summary>
    /// Removes backup records older than <paramref name="retentionDays"/> while keeping at least
    /// <paramref name="keepMinPerTarget"/> newest records per binding/file/snapshot category.
    /// </summary>
    public PruneResult PruneOldBackups(int retentionDays, int keepMinPerTarget, DateTime? nowUtc = null)
    {
        if (retentionDays <= 0 || !Directory.Exists(_backupFolder))
            return new PruneResult(0, 0, 0);

        var cutoff = (nowUtc ?? DateTime.UtcNow).AddDays(-retentionDays);
        var keepMin = Math.Max(1, keepMinPerTarget);
        var removedRecords = 0;
        var removedFiles = 0;
        long freed = 0;

        void TryDeleteFile(string path)
        {
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
                return;
            var len = new FileInfo(path).Length;
            File.Delete(path);
            removedFiles++;
            freed += len;
        }

        foreach (var group in GetBackups().GroupBy(b => $"{b.SiteName}|{b.BindingInformation}", StringComparer.OrdinalIgnoreCase))
        {
            foreach (var old in group.OrderByDescending(b => b.CreatedUtc).Skip(keepMin).Where(b => b.CreatedUtc < cutoff))
            {
                TryDeleteFile(old.FilePath);
                TryDeleteFile(old.ConfigBackupPath);
                removedRecords++;
            }
        }

        foreach (var group in GetCcsFileBackups().GroupBy(b => $"{b.StorePath}|{b.FileName}", StringComparer.OrdinalIgnoreCase))
        {
            foreach (var old in group.OrderByDescending(b => b.CreatedUtc).Skip(keepMin).Where(b => b.CreatedUtc < cutoff))
            {
                TryDeleteFile(old.FilePath);
                TryDeleteFile(old.PreviousBackupPath);
                removedRecords++;
            }
        }

        // Web.config backups share the folder but are not binding records. Keep the newest
        // records per site, and delete the JSON and its copy together.
        foreach (var group in GetWebConfigBackups().GroupBy(b => b.WebConfigPath, StringComparer.OrdinalIgnoreCase))
        {
            foreach (var old in group.OrderByDescending(b => b.CreatedUtc).Skip(keepMin).Where(b => b.CreatedUtc < cutoff))
            {
                TryDeleteFile(old.FilePath);
                TryDeleteFile(old.BackupPath);
                removedRecords++;
            }
        }

        foreach (var old in GetCcsSnapshots().OrderByDescending(s => s.CreatedUtc).Skip(keepMin).Where(s => s.CreatedUtc < cutoff))
        {
            TryDeleteFile(old.FilePath);
            removedRecords++;
        }

        return new PruneResult(removedRecords, removedFiles, freed);
    }

    /// <summary>Reads web.config backup records for pruning. A broken record is skipped here and stays on disk.</summary>
    private IReadOnlyList<WebConfigBackupRecord> GetWebConfigBackups()
    {
        var records = new List<WebConfigBackupRecord>();

        try
        {
            foreach (var path in Directory.EnumerateFiles(_backupFolder, "webconfig-*.json"))
            {
                try
                {
                    var record = JsonSerializer.Deserialize<WebConfigBackupRecord>(File.ReadAllText(path), SerializerOptions);
                    if (record is not null)
                        records.Add(record);
                }
                catch (Exception ex) when (ex is IOException or JsonException or UnauthorizedAccessException)
                {
                    // Leave a record that cannot be read in place for a person to inspect.
                }
            }
        }
        catch (DirectoryNotFoundException)
        {
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }

        return records.OrderByDescending(r => r.CreatedUtc).ToList();
    }

    private static BindingBackupRecord ToRecord(string jsonPath, BackupFile file, string configCopy) =>
        new()
        {
            FilePath = jsonPath,
            BackupVersion = file.BackupVersion,
            CreatedLocal = file.CreatedLocal,
            CreatedUtc = file.CreatedUtc,
            SiteName = file.SiteName,
            SiteId = file.SiteId,
            Protocol = file.Protocol,
            BindingInformation = file.BindingInformation,
            PreviousThumbprint = file.PreviousThumbprint,
            PreviousStore = file.PreviousStore,
            SslFlags = file.SslFlags,
            Action = file.Action,
            MappingKey = file.MappingKey,
            PreviousMappingThumbprint = file.PreviousMappingThumbprint,
            PreviousMappingStore = file.PreviousMappingStore,
            PreviousMappingApplicationId = file.PreviousMappingApplicationId,
            ConfigBackupPath = configCopy
        };

    /// <summary>Serialized shape of a CCS store-file backup. No password is stored.</summary>
    private sealed class CcsFileBackupFile
    {
        public int BackupVersion { get; set; }
        public DateTime CreatedLocal { get; set; }
        public DateTime CreatedUtc { get; set; }
        public string Action { get; set; } = "";
        public string StorePath { get; set; } = "";
        public string FileName { get; set; } = "";
        public string PreviousThumbprint { get; set; } = "";
        public string PreviousExpiry { get; set; } = "";
        public string PreviousBackupPath { get; set; } = "";
        public string NewThumbprint { get; set; } = "";
        public string NewExpiry { get; set; } = "";
        public string NewFileName { get; set; } = "";
    }

    /// <summary>Serialized shape of a CCS configuration snapshot. Presence flags only, no secrets.</summary>
    private sealed class CcsSnapshotFile
    {
        public int BackupVersion { get; set; }
        public DateTime CreatedLocal { get; set; }
        public DateTime CreatedUtc { get; set; }
        public string Action { get; set; } = "";
        public string Availability { get; set; } = "";
        public string StorePath { get; set; } = "";
        public string IdentityName { get; set; } = "";
        public bool HasSharePassword { get; set; }
        public bool HasPrivateKeyPassword { get; set; }
        public string Source { get; set; } = "";
    }

    /// <summary>Serialized shape of the backup file. Version 1 files simply lack the mapping fields.</summary>
    private sealed class BackupFile
    {
        public int BackupVersion { get; set; }
        public DateTime CreatedLocal { get; set; }
        public DateTime CreatedUtc { get; set; }
        public string SiteName { get; set; } = "";
        public long SiteId { get; set; }
        public string Protocol { get; set; } = "";
        public string BindingInformation { get; set; } = "";
        public string PreviousThumbprint { get; set; } = "";
        public string PreviousStore { get; set; } = "";
        public int SslFlags { get; set; }
        public string Action { get; set; } = "";
        public string MappingKey { get; set; } = "";
        public string PreviousMappingThumbprint { get; set; } = "";
        public string PreviousMappingStore { get; set; } = "";
        public string PreviousMappingApplicationId { get; set; } = "";
        public string ApplicationHostConfigBackup { get; set; } = "";
    }
}
