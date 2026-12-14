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
        var entry = new JournalEntry
        {
            Time = DateTime.UtcNow,
            Action = action,
            Target = target,
            Detail = detail,
            Verification = verification,
            Result = succeeded ? "Succeeded" : "Failed",
            User = Environment.UserName,
            Machine = Environment.MachineName
        };

        try
        {
            lock (Gate)
            {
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
        {
            if (!File.Exists(FilePath))
                return Array.Empty<JournalEntry>();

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
        text.AppendLine("Time,Action,Target,Detail,Verification,Result,User,Machine");
        foreach (var entry in entries)
            text.AppendLine(string.Join(",", new[]
            {
                entry.TimeText, entry.Action, entry.Target, entry.Detail,
                entry.Verification, entry.Result, entry.User, entry.Machine
            }.Select(Escape)));
        return text.ToString();
    }

    private static string Escape(string value) =>
        value.Contains(',') || value.Contains('"') || value.Contains('\n') || value.Contains('\r')
            ? "\"" + value.Replace("\"", "\"\"") + "\""
            : value;
}
