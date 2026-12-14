using System.ComponentModel;

namespace MicronIISSSLManager.Models;

/// <summary>
/// One recorded change: what was done, to what, when, by whom, and what was checked afterwards.
/// The journal is append-only; entries are never edited.
/// </summary>
public sealed class JournalEntry
{
    /// <summary>Time of the change. New entries write UTC; see <see cref="TimeZone"/>.</summary>
    [Browsable(false)]
    public DateTime Time { get; init; }

    [DisplayName("Time")]
    public string TimeText => TimeZone.Equals("UTC", StringComparison.OrdinalIgnoreCase)
        ? Time.ToString("yyyy-MM-dd HH:mm:ss") + " UTC"
        : Time.ToString("yyyy-MM-dd HH:mm:ss") + " (zone not recorded)";

    [DisplayName("Action")]
    public string Action { get; init; } = "";

    [DisplayName("Target")]
    public string Target { get; init; } = "";

    [DisplayName("Detail")]
    public string Detail { get; init; } = "";

    [DisplayName("Verification")]
    public string Verification { get; init; } = "";

    /// <summary>
    /// Zone the time was written in. Older entries have no value: the field did not exist, so the
    /// zone cannot be known and the view says so instead of guessing.
    /// </summary>
    [DisplayName("Time zone")]
    public string TimeZone { get; init; } = "";

    /// <summary>Succeeded or Failed.</summary>
    [DisplayName("Result")]
    public string Result { get; init; } = "";

    [DisplayName("User")]
    public string User { get; init; } = "";

    [DisplayName("Machine")]
    public string Machine { get; init; } = "";

    /// <summary>Hash of the entry before this one, so a removed or edited line is detectable.</summary>
    [Browsable(false)]
    public string PrevHash { get; init; } = "";

    /// <summary>SHA-256 of this entry and <see cref="PrevHash"/>.</summary>
    [Browsable(false)]
    public string Hash { get; set; } = "";

    /// <summary>True for an entry written before the hash chain existed.</summary>
    [Browsable(false)]
    public bool IsLegacy => Hash.Length == 0;

    [DisplayName("Chain")]
    public string ChainText => IsLegacy ? "Legacy (no hash)" : "Hashed";
}
