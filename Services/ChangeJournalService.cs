using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

/// <summary>
/// Append-only record of changes (assignment, rollback, CCS change, renewal commit) with the time,
/// target and verification result, stored as one JSON object per line. It is written next to the
/// settings so an audit can export it without a database.
/// </summary>
public static class ChangeJournalService
{
    private static readonly object Gate = new();
    private static readonly JsonSerializerOptions LineOptions = new();
    private static readonly JsonSerializerOptions ExportOptions = new() { WriteIndented = true };

    /// <summary>Journal file. Tests point this at a temporary file.</summary>
    public static string FilePath { get; set; } = DefaultFilePath;

    public static string DefaultFilePath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "MICRON", "IIS-SSL-Manager", "journal", "changes.jsonl");

    public static bool Record(string action, string target, string detail, string verification, bool succeeded)
    {
        try
        {
            lock (Gate)
            {
                var previous = ReadUnlocked();
                // Legacy entries have no hash, so the chain starts at the first hashed entry.
                var prevHash = previous.LastOrDefault(e => e.Hash.Length > 0)?.Hash ?? "";
                var entry = new JournalEntry
                {
                    Time = DateTime.UtcNow,
                    Action = action,
                    Target = target,
                    Detail = detail,
                    Verification = verification,
                    Result = succeeded ? "Succeeded" : "Failed",
                    User = Environment.UserName,
                    Machine = Environment.MachineName,
                    TimeZone = "UTC",
                    PrevHash = prevHash
                };
                entry.Hash = ComputeHash(entry);

                var folder = Path.GetDirectoryName(FilePath);
                if (!string.IsNullOrWhiteSpace(folder))
                    Directory.CreateDirectory(folder);

                File.AppendAllText(FilePath, JsonSerializer.Serialize(entry, LineOptions) + Environment.NewLine, Encoding.UTF8);
            }
            return true;
        }
        catch
        {
            // A journal write must never hide the change itself.
            return false;
        }
    }

    public static IReadOnlyList<JournalEntry> Read()
    {
        lock (Gate)
            return ReadUnlocked();
    }

    private static List<JournalEntry> ReadUnlocked()
    {
        if (!File.Exists(FilePath))
            return new List<JournalEntry>();

        var entries = new List<JournalEntry>();
        foreach (var line in File.ReadLines(FilePath))
        {
            if (string.IsNullOrWhiteSpace(line))
                continue;

            try
            {
                if (JsonSerializer.Deserialize<JournalEntry>(line) is { } entry)
                    entries.Add(entry);
            }
            catch (JsonException)
            {
                // Skip a damaged line rather than losing the rest of the audit trail.
            }
        }
        return entries;
    }

    /// <summary>
    /// Recomputes every hash in file order. A changed line, a removed line or a reordered pair
    /// breaks the chain at that point.
    /// </summary>
    public static (bool Ok, int Index, string Message) Verify()
    {
        var entries = Read();
        var prevHash = "";
        var hashed = 0;
        var legacy = 0;
        var chainStarted = false;

        for (var i = 0; i < entries.Count; i++)
        {
            var entry = entries[i];

            // Entries from before the chain existed carry no hash. They are counted, not checked,
            // and they must come first: a hashless entry after a hashed one means a line was added.
            if (entry.IsLegacy)
            {
                if (chainStarted)
                    return (false, i, $"Entry {i + 1} has no hash but follows a hashed entry.");

                legacy++;
                continue;
            }

            if (!chainStarted)
            {
                if (entry.PrevHash.Length != 0)
                    return (false, i, $"Entry {i + 1} starts the chain but points at an entry that has no hash.");

                chainStarted = true;
            }
            else if (!string.Equals(entry.PrevHash, prevHash, StringComparison.Ordinal))
            {
                return (false, i, $"Entry {i + 1} does not follow the previous entry.");
            }

            if (!string.Equals(entry.Hash, ComputeHash(entry), StringComparison.OrdinalIgnoreCase))
                return (false, i, $"Entry {i + 1} was changed after it was written.");

            prevHash = entry.Hash;
            hashed++;
        }

        if (hashed == 0)
            return (true, -1, legacy == 0
                ? "The journal is empty."
                : $"{legacy} legacy entr{(legacy == 1 ? "y has" : "ies have")} no hash; there is no chain to check yet.");

        var note = legacy > 0
            ? $" {legacy} legacy entr{(legacy == 1 ? "y has" : "ies have")} no hash and {(legacy == 1 ? "was" : "were")} not checked."
            : "";
        return (true, -1, $"The chain of {hashed} entr{(hashed == 1 ? "y is" : "ies is")} intact.{note}");
    }

    /// <summary>
    /// Time zone is deliberately not part of the hash: entries written before the field existed
    /// must still verify, and the field only describes how to read the time.
    /// </summary>
    public static string ComputeHash(JournalEntry entry)
    {
        var text = string.Join("|", new[]
        {
            entry.PrevHash, entry.Time.ToString("O"), entry.Action, entry.Target, entry.Detail,
            entry.Verification, entry.Result, entry.User, entry.Machine
        });
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(text)));
    }

    /// <summary>Writes the journal to a CSV or JSON file chosen by the file extension.</summary>
    public static (bool Ok, int Count, string Error) Export(string path)
    {
        try
        {
            var entries = Read();
            if (Path.GetExtension(path).Equals(".json", StringComparison.OrdinalIgnoreCase))
                File.WriteAllText(path, JsonSerializer.Serialize(entries, ExportOptions), Encoding.UTF8);
            else
                File.WriteAllText(path, ToCsv(entries), Encoding.UTF8);

            return (true, entries.Count, "");
        }
        catch (Exception ex)
        {
            return (false, 0, ex.Message);
        }
    }

    public static string ToCsv(IReadOnlyList<JournalEntry> entries)
    {
        var text = new StringBuilder();
        text.AppendLine("Time,TimeZone,Action,Target,Detail,Verification,Result,User,Machine,PrevHash,Hash");
        foreach (var entry in entries)
            text.AppendLine(string.Join(",", new[]
            {
                entry.TimeText,
                entry.TimeZone.Length > 0 ? entry.TimeZone : "(not recorded)",
                entry.Action, entry.Target, entry.Detail,
                entry.Verification, entry.Result, entry.User, entry.Machine,
                entry.PrevHash, entry.Hash
            }.Select(Escape)));
        return text.ToString();
    }

    private static string Escape(string value) =>
        value.Contains(',') || value.Contains('"') || value.Contains('\n') || value.Contains('\r')
            ? "\"" + value.Replace("\"", "\"\"") + "\""
            : value;
}
