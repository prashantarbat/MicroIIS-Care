namespace MicronIISSSLManager.Models;

/// <summary>
/// The changes a site's web.config can receive: an HSTS response header, a permanent HTTP-to-HTTPS
/// redirect rule, or both. It is a flag record so the preview and the apply use the same choice.
/// </summary>
public sealed record HttpsPolicyOptions(bool AddHsts, bool AddRedirect)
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
    string FilePath,
    DateTime CreatedLocal,
    DateTime CreatedUtc,
    string SiteName,
    string WebConfigPath,
    string BackupPath,
    bool PreviouslyExisted,
    string Sha256,
    bool ReadBackOk,
    string ReadBackNote);

/// <summary>Outcome of a web.config write, with the backup that can undo it.</summary>
public sealed record HttpsPolicyResult(bool Ok, string Error, string Detail, WebConfigBackupRecord? Backup);
