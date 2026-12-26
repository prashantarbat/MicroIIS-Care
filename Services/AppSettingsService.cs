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
        RemoteServers = (RemoteServers ?? "").Trim()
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
}
