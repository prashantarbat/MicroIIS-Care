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
                var prevHash = previous.Count > 0 ? previous[^1].Hash : "";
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

        for (var i = 0; i < entries.Count; i++)
        {
            var entry = entries[i];
            if (!string.Equals(entry.PrevHash, prevHash, StringComparison.Ordinal))
                return (false, i, $"Entry {i + 1} does not follow the previous entry.");

            if (!string.Equals(entry.Hash, ComputeHash(entry), StringComparison.OrdinalIgnoreCase))
                return (false, i, $"Entry {i + 1} was changed after it was written.");

            prevHash = entry.Hash;
        }

        return (true, -1, $"All {entries.Count} journal entr{(entries.Count == 1 ? "y is" : "ies are")} intact.");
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
