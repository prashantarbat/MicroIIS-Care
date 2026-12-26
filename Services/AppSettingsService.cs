using System.IO.Compression;
using System.Net;
using System.Text.Json;

namespace MicronIISSSLManager.Services;

public sealed record AppSettings
{
    public int RenewalWindowDays { get; init; } = 30;
    public string HandoffFolder { get; init; } = RenewalHandoffService.DefaultFolder;
    public string BackupFolder { get; init; } = BackupService.DefaultBackupFolder;
    public int BackupRetentionDays { get; init; } = 90;
    public int BackupKeepMinPerTarget { get; init; } = 3;
    public string AcmeClientPath { get; init; } = "";
    public string RemoteServers { get; init; } = "";
    public bool HideDevHttpSysPorts { get; init; }
    public bool HttpSysIssuesOnly { get; init; }
    public bool UnusedExpiredCertsOnly { get; init; }
    public bool EasyMode { get; init; } = true;
    public bool ShowWelcomeOnStartup { get; init; } = true;
    public bool MinimizeToTrayMonitor { get; init; } = false;
    public string OutboundProxyUrl { get; init; } = "";
    public bool UseDefaultProxyCredentials { get; init; } = true;
    public string OrganizationName { get; init; } = "";
    public string ReportFooterText { get; init; } = "";
    public bool AccessibilityLargeHighContrast { get; init; } = false;

    public AppSettings Normalized() => this with
    {
        RenewalWindowDays = Math.Clamp(RenewalWindowDays, 1, 365),
        HandoffFolder = string.IsNullOrWhiteSpace(HandoffFolder)
            ? RenewalHandoffService.DefaultFolder
            : HandoffFolder.Trim(),
        BackupFolder = string.IsNullOrWhiteSpace(BackupFolder)
            ? BackupService.DefaultBackupFolder
            : BackupFolder.Trim(),
        BackupRetentionDays = Math.Clamp(BackupRetentionDays, 0, 3650),
        BackupKeepMinPerTarget = Math.Clamp(BackupKeepMinPerTarget, 1, 100),
        AcmeClientPath = (AcmeClientPath ?? "").Trim(),
        RemoteServers = (RemoteServers ?? "").Trim(),
        OutboundProxyUrl = (OutboundProxyUrl ?? "").Trim(),
        OrganizationName = (OrganizationName ?? "").Trim(),
        ReportFooterText = (ReportFooterText ?? "").Trim()
    };
}

public sealed record AppSettingsLoadResult(AppSettings Settings, string Error)
{
    public bool Succeeded => Error.Length == 0;
}

/// <summary>
/// Reads and saves operator settings in ProgramData. ACME account and renewal settings remain
/// inside the external ACME client; only its executable path is stored here.
/// </summary>
public sealed class AppSettingsService
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true
    };

    private readonly string _settingsPath;

    public AppSettingsService(string? settingsPath = null)
    {
        _settingsPath = settingsPath ?? DefaultSettingsPath;
    }

    public static string DefaultSettingsPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "MICRON",
        "IIS-SSL-Manager",
        "settings.json");

    public string SettingsPath => _settingsPath;

    public AppSettingsLoadResult Load()
    {
        try
        {
            var parsed = JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(_settingsPath), JsonOptions);
            if (parsed is null)
            {
                return new AppSettingsLoadResult(
                    new AppSettings(),
                    $"Settings file {_settingsPath} contains no settings object. Defaults are in memory; the file was left untouched.");
            }

            return new AppSettingsLoadResult(parsed.Normalized(), "");
        }
        catch (FileNotFoundException)
        {
            return new AppSettingsLoadResult(new AppSettings(), "");
        }
        catch (DirectoryNotFoundException)
        {
            return new AppSettingsLoadResult(new AppSettings(), "");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or NotSupportedException)
        {
            return new AppSettingsLoadResult(
                new AppSettings(),
                $"Settings could not be loaded from {_settingsPath}: {ex.Message}. Defaults are in memory; the file was left untouched.");
        }
    }

    public (bool Ok, string Error) Save(AppSettings settings, bool replaceInvalidFile = false)
    {
        string? temporary = null;
        try
        {
            var normalized = settings.Normalized();
            var dir = Path.GetDirectoryName(_settingsPath);
            if (!string.IsNullOrWhiteSpace(dir))
                Directory.CreateDirectory(dir);

            try
            {
                var existing = JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(_settingsPath), JsonOptions);
                if (existing is null)
                    throw new JsonException("The file contains no settings object.");
            }
            catch (FileNotFoundException)
            {
            }
            catch (DirectoryNotFoundException)
            {
            }
            catch (JsonException ex)
            {
                if (!replaceInvalidFile)
                {
                    return (false,
                        $"Existing settings are unreadable and were not overwritten: {ex.Message}. " +
                        "Review or back up the file before replacing it.");
                }

                var preservedCopy = $"{_settingsPath}.corrupt-{DateTime.UtcNow:yyyyMMddHHmmssfff}.bak";
                File.Copy(_settingsPath, preservedCopy, overwrite: false);
            }

            temporary = $"{_settingsPath}.{Guid.NewGuid():N}.tmp";
            File.WriteAllText(temporary, JsonSerializer.Serialize(normalized, JsonOptions));
            File.Move(temporary, _settingsPath, overwrite: true);
            return (true, "");
        }
        catch (Exception ex)
        {
            return (false, $"Settings could not be saved to {_settingsPath}: {ex.Message}");
        }
        finally
        {
            if (temporary is not null && File.Exists(temporary))
            {
                try
                {
                    File.Delete(temporary);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // A cleanup failure must not mask the original save result.
                }
            }
        }
    }

    public static HttpClientHandler CreateHttpHandler(AppSettings? settings = null)
    {
        var active = (settings ?? new AppSettingsService().Load().Settings).Normalized();
        var handler = new HttpClientHandler
        {
            UseProxy = true,
            UseDefaultCredentials = active.UseDefaultProxyCredentials
        };

        if (!string.IsNullOrWhiteSpace(active.OutboundProxyUrl) &&
            Uri.TryCreate(active.OutboundProxyUrl, UriKind.Absolute, out var proxyUri) &&
            (proxyUri.Scheme == Uri.UriSchemeHttp || proxyUri.Scheme == Uri.UriSchemeHttps))
        {
            handler.Proxy = new WebProxy(proxyUri)
            {
                UseDefaultCredentials = active.UseDefaultProxyCredentials
            };
        }
        else
        {
            handler.DefaultProxyCredentials = active.UseDefaultProxyCredentials
                ? CredentialCache.DefaultNetworkCredentials
                : null;
        }

        return handler;
    }

    public static (bool Ok, string Message) ExportProfileBundle(
        string destinationZipPath,
        AppSettings settings,
        string? acmeRegistryPath = null)
    {
        if (string.IsNullOrWhiteSpace(destinationZipPath))
            return (false, "Choose a destination .zip file path.");

        var fullZip = Path.GetFullPath(destinationZipPath.Trim());
        var stage = Path.Combine(Path.GetTempPath(), $"micron-profile-{Guid.NewGuid():N}");
        var tempZip = Path.Combine(Path.GetTempPath(), $"micron-profile-{Guid.NewGuid():N}.zip");

        try
        {
            Directory.CreateDirectory(stage);
            var normalized = settings.Normalized();
            File.WriteAllText(Path.Combine(stage, "settings.json"), JsonSerializer.Serialize(normalized, JsonOptions));

            var acmeEntries = AcmeClientService.LoadManagedEntries(acmeRegistryPath);
            if (acmeEntries.Count > 0)
                File.WriteAllText(Path.Combine(stage, "acme-managed.json"), JsonSerializer.Serialize(acmeEntries, JsonOptions));

            File.WriteAllText(
                Path.Combine(stage, "profile-manifest.txt"),
                $"{AppInfo.ProductName} V{AppInfo.Version} Server Profile\nExportedUtc: {DateTime.UtcNow:yyyy-MM-dd HH:mm:ss}Z\nSecrets: None (passwords and DPAPI keys are never exported).\n");

            var dir = Path.GetDirectoryName(fullZip);
            if (!string.IsNullOrWhiteSpace(dir))
                Directory.CreateDirectory(dir);

            ZipFile.CreateFromDirectory(stage, tempZip, CompressionLevel.Optimal, includeBaseDirectory: false);
            File.Move(tempZip, fullZip, overwrite: true);
            return (true, $"Exported server profile ({acmeEntries.Count} ACME profile(s)) to {fullZip}.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
        {
            return (false, $"Could not export server profile: {ex.Message}");
        }
        finally
        {
            try { if (File.Exists(tempZip)) File.Delete(tempZip); } catch { }
            try { if (Directory.Exists(stage)) Directory.Delete(stage, true); } catch { }
        }
    }

    public (bool Ok, AppSettings? ImportedSettings, int AcmeCount, string Message) ImportProfileBundle(
        string sourceZipPath,
        string? acmeRegistryPath = null)
    {
        if (string.IsNullOrWhiteSpace(sourceZipPath) || !File.Exists(sourceZipPath))
            return (false, null, 0, "Selected profile .zip file was not found.");

        var stage = Path.Combine(Path.GetTempPath(), $"micron-profile-in-{Guid.NewGuid():N}");
        try
        {
            ZipFile.ExtractToDirectory(sourceZipPath, stage, overwriteFiles: true);
            var settingsFile = Path.Combine(stage, "settings.json");
            if (!File.Exists(settingsFile))
                return (false, null, 0, "The selected archive does not contain settings.json.");

            var parsed = JsonSerializer.Deserialize<AppSettings>(File.ReadAllText(settingsFile), JsonOptions);
            if (parsed is null)
                return (false, null, 0, "settings.json inside the archive was empty.");

            var normalized = parsed.Normalized();
            var saved = Save(normalized, replaceInvalidFile: true);
            if (!saved.Ok)
                return (false, null, 0, saved.Error);

            var acmeImported = 0;
            var acmeFile = Path.Combine(stage, "acme-managed.json");
            if (File.Exists(acmeFile))
            {
                var entries = JsonSerializer.Deserialize<List<AcmeManagedEntry>>(File.ReadAllText(acmeFile), JsonOptions) ?? [];
                foreach (var entry in entries)
                {
                    AcmeClientService.SaveManagedEntry(entry, acmeRegistryPath);
                    acmeImported++;
                }
            }

            return (true, normalized, acmeImported, $"Imported settings and {acmeImported} ACME profile(s).");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or InvalidDataException)
        {
            return (false, null, 0, $"Could not import server profile: {ex.Message}");
        }
        finally
        {
            try { if (Directory.Exists(stage)) Directory.Delete(stage, true); } catch { }
        }
    }
}
