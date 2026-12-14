using System.ComponentModel;

namespace MicronIISSSLManager.Models;

/// <summary>
/// A saved snapshot of the central certificate store configuration, written before the app changes a
/// global CCS setting. Passwords are recorded only as "configured" or not: their values are never
/// written to a snapshot.
/// </summary>
public sealed class CcsBackupRecord
{
    public string FilePath { get; init; } = "";

    public DateTime CreatedLocal { get; init; }

    public DateTime CreatedUtc { get; init; }

    /// <summary>The change this snapshot was taken before, e.g. "before disabling CCS".</summary>
    public string Action { get; init; } = "";

    /// <summary>Provider state at snapshot time.</summary>
    public string Availability { get; init; } = "";

    public string StorePath { get; init; } = "";

    public string IdentityName { get; init; } = "";

    public bool HasSharePassword { get; init; }

    public bool HasPrivateKeyPassword { get; init; }

    /// <summary>Where the snapshot's state came from, e.g. the cmdlet or unverified registry values.</summary>
    public string Source { get; init; } = "";

    [DisplayName("Created")]
    public string CreatedDisplay => CreatedLocal.ToString("yyyy-MM-dd HH:mm:ss");

    [DisplayName("Before")]
    public string ActionDisplay => Action;

    [DisplayName("CCS state")]
    public string StateDisplay => Availability;

    [DisplayName("Store path")]
    public string StorePathDisplay => StorePath.Length > 0 ? StorePath : "(none recorded)";

    [DisplayName("Identity")]
    public string IdentityDisplay => IdentityName.Length > 0 ? IdentityName : "(app pool identity)";

    [DisplayName("Passwords")]
    public string PasswordDisplay
    {
        get
        {
            var configured = new List<string>();
            if (HasSharePassword) configured.Add("share");
            if (HasPrivateKeyPassword) configured.Add("private key");
            return configured.Count > 0 ? string.Join(" + ", configured) + " configured" : "none configured";
        }
    }

    [DisplayName("State source")]
    public string SourceDisplay => Source;

    [DisplayName("Record")]
    public string RecordName => Path.GetFileName(FilePath);
}
