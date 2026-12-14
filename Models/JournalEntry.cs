using System.ComponentModel;

namespace MicronIISSSLManager.Models;

/// <summary>
/// One recorded change: what was done, to what, when, by whom, and what was checked afterwards.
/// The journal is append-only; entries are never edited.
/// </summary>
public sealed class JournalEntry
{
    /// <summary>Time of the change in UTC, so an audit on another time zone reads it the same way.</summary>
    [Browsable(false)]
    public DateTime Time { get; init; }

    [DisplayName("Action")]
    public string Action { get; init; } = "";

    [DisplayName("Target")]
    public string Target { get; init; } = "";

    [DisplayName("Detail")]
    public string Detail { get; init; } = "";

    [DisplayName("Verification")]
    public string Verification { get; init; } = "";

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

    [DisplayName("Time (UTC)")]
    public string TimeText => Time.ToString("yyyy-MM-dd HH:mm:ss") + " UTC";
}
