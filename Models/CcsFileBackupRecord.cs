using System.ComponentModel;

namespace MicronIISSSLManager.Models;

/// <summary>
/// One record of a CCS store file written by the app, naming the file that was replaced (copied to the
/// backup folder, never a password) so the previous file can be put back. A record with no earlier
/// file means the import created the file, and restoring it removes it again.
/// </summary>
public sealed class CcsFileBackupRecord
{
    public string FilePath { get; init; } = "";

    public DateTime CreatedLocal { get; init; }

    public DateTime CreatedUtc { get; init; }

    /// <summary>What the write did, e.g. "before replacing contoso.com.pfx".</summary>
    public string Action { get; init; } = "";

    public string StorePath { get; init; } = "";

    public string FileName { get; init; } = "";

    public string PreviousThumbprint { get; init; } = "";

    public string PreviousExpiry { get; init; } = "";

    /// <summary>Copy of the file that was replaced, empty when the write created a new file.</summary>
    public string PreviousBackupPath { get; init; } = "";

    public string NewThumbprint { get; init; } = "";

    public string NewExpiry { get; init; } = "";

    /// <summary>Name a rename created, empty for every other record; the restore removes it again.</summary>
    public string NewFileName { get; init; } = "";

    [DisplayName("Created")]
    public string CreatedDisplay => CreatedLocal.ToString("yyyy-MM-dd HH:mm:ss");

    [DisplayName("Before")]
    public string ActionDisplay => Action;

    [DisplayName("Store file")]
    public string FileDisplay => NewFileName.Length > 0 ? $"{FileName} → {NewFileName}" : FileName;

    [DisplayName("Previous certificate")]
    public string PreviousDisplay => PreviousThumbprint.Length == 0
        ? "(no earlier file)"
        : $"{PreviousThumbprint} expires {PreviousExpiry}";

    [DisplayName("Written certificate")]
    public string NewDisplay => NewThumbprint.Length == 0
        ? "(not recorded)"
        : $"{NewThumbprint} expires {NewExpiry}";

    [DisplayName("Store folder")]
    public string StoreDisplay => StorePath;

    [DisplayName("Record")]
    public string RecordName => Path.GetFileName(FilePath);

    [DisplayName("Restorable")]
    public string Restorable { get; set; } = "";
}
