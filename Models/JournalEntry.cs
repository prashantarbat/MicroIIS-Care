namespace MicronIISSSLManager.Models;

/// <summary>
/// One recorded change: what was done, to what, when, by whom, and what was checked afterwards.
/// The journal is append-only; entries are never edited.
/// </summary>
public sealed class JournalEntry
{
    public DateTime Time { get; init; }

    public string Action { get; init; } = "";

    public string Target { get; init; } = "";

    public string Detail { get; init; } = "";

    public string Verification { get; init; } = "";

    /// <summary>Succeeded or Failed.</summary>
    public string Result { get; init; } = "";

    public string User { get; init; } = "";

    public string Machine { get; init; } = "";

    public string TimeText => Time.ToString("yyyy-MM-dd HH:mm:ss");
}
