namespace MicronIISSSLManager.Models;

/// <summary>
/// The changes a site's web.config can receive: an HSTS response header, a permanent HTTP-to-HTTPS
/// redirect rule, or both. It is a flag record so the preview and the apply use the same choice.
/// </summary>
public sealed record HttpsPolicyOptions(bool AddHsts, bool AddRedirect, bool AllowAcmeHttpChallenge = true)
{
    public bool Any => AddHsts || AddRedirect;
}

/// <summary>
/// One site's web.config before a change: its path, the settings already present, and the exact
/// text that would be written. The original text is kept so the apply can compare and restore.
/// </summary>
public sealed record HttpsPolicyPreview(
    bool Ok,
    string Error,
    string SiteName,
    string WebConfigPath,
    bool FileExists,
    bool HasHsts,
    bool HasRedirect,
    string OriginalText,
    string UpdatedText,
    string Summary);

/// <summary>
/// The backup written before a web.config change. The copy is read back and hashed so the record
/// proves what the file looked like. PreviouslyExisted is false for a new file.
/// </summary>
public sealed record WebConfigBackupRecord(
    [property: System.ComponentModel.Browsable(false)] string FilePath,
    [property: System.ComponentModel.DisplayName("Saved")] DateTime CreatedLocal,
    [property: System.ComponentModel.Browsable(false)] DateTime CreatedUtc,
    [property: System.ComponentModel.DisplayName("Site")] string SiteName,
    [property: System.ComponentModel.DisplayName("web.config")] string WebConfigPath,
    [property: System.ComponentModel.Browsable(false)] string BackupPath,
    [property: System.ComponentModel.DisplayName("Existed before")] bool PreviouslyExisted,
    [property: System.ComponentModel.Browsable(false)] string Sha256,
    [property: System.ComponentModel.DisplayName("Backup check")] bool ReadBackOk,
    [property: System.ComponentModel.Browsable(false)] string ReadBackNote);

/// <summary>Outcome of putting a web.config backup back.</summary>
public sealed record WebConfigRestoreResult(bool Ok, string Error, string Detail);

/// <summary>Outcome of a web.config write, with the backup that can undo it.</summary>
public sealed record HttpsPolicyResult(bool Ok, string Error, string Detail, WebConfigBackupRecord? Backup);
