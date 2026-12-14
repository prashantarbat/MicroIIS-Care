using System.Text.Json;
using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;
using Xunit;

namespace MicronIISSSLManager.Tests;

[Collection("Journal")]
public sealed class ChangeJournalServiceTests
{
    private static string UseTempJournal(out string original)
    {
        original = ChangeJournalService.FilePath;
        var folder = Path.Combine(Path.GetTempPath(), $"micron-journal-{Guid.NewGuid():N}");
        ChangeJournalService.FilePath = Path.Combine(folder, "changes.jsonl");
        return folder;
    }

    [Fact]
    public void RecordedEntryKeepsTimeTargetAndVerification()
    {
        var folder = UseTempJournal(out var original);
        try
        {
            var ok = ChangeJournalService.Record(
                "Certificate assignment",
                "Shop (*:443:shop.example.com)",
                "Assigned ABCD to Shop.",
                "Applied. TLS probe verified ABCD.",
                true);

            Assert.True(ok);
            var entry = Assert.Single(ChangeJournalService.Read());
            Assert.Equal("Certificate assignment", entry.Action);
            Assert.Equal("Shop (*:443:shop.example.com)", entry.Target);
            Assert.Equal("Applied. TLS probe verified ABCD.", entry.Verification);
            Assert.Equal("Succeeded", entry.Result);
            Assert.NotEqual(default, entry.Time);
            Assert.Equal(Environment.MachineName, entry.Machine);
            Assert.Equal("UTC", entry.TimeZone);
            Assert.EndsWith(" UTC", entry.TimeText);
        }
        finally
        {
            ChangeJournalService.FilePath = original;
            if (Directory.Exists(folder)) Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public void FailedChangeIsRecordedAsFailed()
    {
        var folder = UseTempJournal(out var original);
        try
        {
            ChangeJournalService.Record("Binding rollback", "Shop (*:443:shop.example.com)", "IIS write failed.", "Not applied.", false);

            var entry = Assert.Single(ChangeJournalService.Read());
            Assert.Equal("Failed", entry.Result);
            Assert.Equal("Not applied.", entry.Verification);
        }
        finally
        {
            ChangeJournalService.FilePath = original;
            if (Directory.Exists(folder)) Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public void AnEntryWithoutAZoneDoesNotClaimToBeUtc()
    {
        var legacy = new JournalEntry
        {
            Time = new DateTime(2026, 1, 2, 3, 4, 5),
            Action = "Certificate assignment",
            TimeZone = ""
        };

        Assert.Equal("2026-01-02 03:04:05 (zone not recorded)", legacy.TimeText);
    }

    [Fact]
    public void AddingTheZoneFieldKeepsTheOlderChainValid()
    {
        // Older entries were written before the zone field existed. Their hash still covers the
        // same fields, so a file that mixes old and new entries verifies as one chain.
        var old = new JournalEntry
        {
            Time = new DateTime(2026, 1, 2, 3, 4, 5, DateTimeKind.Utc),
            Action = "CCS enable",
            Target = "D:\\CCS",
            User = "ops",
            Machine = "WEB01",
            Result = "Succeeded",
            TimeZone = ""
        };
        old.Hash = ChangeJournalService.ComputeHash(old);

        var current = new JournalEntry
        {
            Time = new DateTime(2026, 1, 2, 4, 4, 5, DateTimeKind.Utc),
            Action = "CCS disable",
            Target = "D:\\CCS",
            User = "ops",
            Machine = "WEB01",
            Result = "Succeeded",
            TimeZone = "UTC",
            PrevHash = old.Hash
        };
        current.Hash = ChangeJournalService.ComputeHash(current);

        Assert.Equal(current.Hash, ChangeJournalService.ComputeHash(current));
        Assert.Equal(old.Hash, current.PrevHash);
    }

    [Fact]
    public void LegacyEntryWithoutAHashDoesNotBreakTheChain()
    {
        var folder = UseTempJournal(out var original);
        try
        {
            Directory.CreateDirectory(folder);
            var legacy = new JournalEntry
            {
                Time = new DateTime(2026, 12, 1, 9, 0, 0),
                Action = "Certificate assignment",
                Target = "Shop",
                Result = "Succeeded",
                User = "ops",
                Machine = "WEB01"
            };
            File.WriteAllText(ChangeJournalService.FilePath, JsonSerializer.Serialize(legacy) + Environment.NewLine);

            ChangeJournalService.Record("CCS enable", "D:\\CCS", "CCS enabled.", "State re-read: enabled.", true);

            var entries = ChangeJournalService.Read();
            var (ok, index, message) = ChangeJournalService.Verify();

            Assert.True(ok, message);
            Assert.Equal(-1, index);
            Assert.Equal("Legacy (no hash)", entries[0].ChainText);
            Assert.Equal("Hashed", entries[1].ChainText);
            Assert.Equal("", entries[1].PrevHash);
            Assert.Contains("1 legacy entry has no hash", message);
            Assert.Contains("No change detected in the chain of 1 entry", message);
        }
        finally
        {
            ChangeJournalService.FilePath = original;
            if (Directory.Exists(folder)) Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public void HashlessEntryAfterAHashedOneFails()
    {
        var folder = UseTempJournal(out var original);
        try
        {
            ChangeJournalService.Record("CCS enable", "D:\\CCS", "CCS enabled.", "State re-read: enabled.", true);
            var legacy = new JournalEntry { Time = new DateTime(2026, 12, 2, 9, 0, 0), Action = "Inserted line" };
            File.AppendAllText(ChangeJournalService.FilePath, JsonSerializer.Serialize(legacy) + Environment.NewLine);

            var (ok, index, message) = ChangeJournalService.Verify();

            Assert.False(ok);
            Assert.Equal(1, index);
            Assert.Contains("has no hash but follows", message);
        }
        finally
        {
            ChangeJournalService.FilePath = original;
            if (Directory.Exists(folder)) Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public void JournalWithOnlyLegacyEntriesHasNoChainYet()
    {
        var folder = UseTempJournal(out var original);
        try
        {
            Directory.CreateDirectory(folder);
            var legacy = new JournalEntry { Time = new DateTime(2026, 12, 1, 9, 0, 0), Action = "Old change" };
            File.WriteAllText(ChangeJournalService.FilePath, JsonSerializer.Serialize(legacy) + Environment.NewLine);

            var (ok, _, message) = ChangeJournalService.Verify();

            Assert.True(ok);
            Assert.Contains("no chain to check yet", message);
        }
        finally
        {
            ChangeJournalService.FilePath = original;
            if (Directory.Exists(folder)) Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public void EntriesFormAVerifiedHashChain()
    {
        var folder = UseTempJournal(out var original);
        try
        {
            ChangeJournalService.Record("CCS enable", "D:\\CCS", "CCS enabled.", "State re-read: enabled.", true);
            ChangeJournalService.Record("Certificate assignment", "Shop", "Assigned ABCD.", "TLS verified.", true);

            var entries = ChangeJournalService.Read();
            var (ok, index, message) = ChangeJournalService.Verify();

            Assert.True(ok, message);
            Assert.Equal(-1, index);
            Assert.NotEmpty(entries[0].Hash);
            Assert.Equal(entries[0].Hash, entries[1].PrevHash);
            Assert.NotEmpty(entries[1].Hash);
        }
        finally
        {
            ChangeJournalService.FilePath = original;
            if (Directory.Exists(folder)) Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public void EditedLineBreaksTheChain()
    {
        var folder = UseTempJournal(out var original);
        try
        {
            ChangeJournalService.Record("Certificate assignment", "Shop", "Assigned ABCD.", "TLS verified.", true);
            var path = ChangeJournalService.FilePath;
            File.WriteAllText(path, File.ReadAllText(path).Replace("Certificate assignment", "Certificate removal"));

            var (ok, index, message) = ChangeJournalService.Verify();

            Assert.False(ok);
            Assert.Equal(0, index);
            Assert.Contains("changed", message, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            ChangeJournalService.FilePath = original;
            if (Directory.Exists(folder)) Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public void CsvExportEscapesCommasAndQuotes()
    {
        var entries = new List<JournalEntry>
        {
            new()
            {
                Time = new DateTime(2026, 12, 14, 9, 30, 0),
                Action = "Certificate assignment",
                Target = "Shop, portal",
                Detail = "Assigned \"ABCD\" to Shop.",
                Verification = "TLS probe verified.",
                Result = "Succeeded",
                User = "ops",
                Machine = "WEB01"
            }
        };

        var csv = ChangeJournalService.ToCsv(entries);
        var lines = csv.Split(Environment.NewLine, StringSplitOptions.RemoveEmptyEntries);

        Assert.StartsWith("Time,TimeZone,Action,Target,Detail,Verification,Result,User,Machine", lines[0]);
        Assert.Contains("\"Shop, portal\"", lines[1]);
        Assert.Contains("\"Assigned \"\"ABCD\"\" to Shop.\"", lines[1]);
        Assert.StartsWith("2026-12-14 09:30:00 (zone not recorded)", lines[1]);
        Assert.Contains("(not recorded)", lines[1]);
    }

    [Fact]
    public void ExportWritesJsonArrayAndCsvFile()
    {
        var folder = UseTempJournal(out var original);
        try
        {
            ChangeJournalService.Record("CCS enable", "D:\\CCS", "CCS enabled.", "State re-read: enabled.", true);
            var jsonPath = Path.Combine(folder, "journal.json");
            var csvPath = Path.Combine(folder, "journal.csv");

            var json = ChangeJournalService.Export(jsonPath);
            var csv = ChangeJournalService.Export(csvPath);

            Assert.True(json.Ok);
            Assert.Equal(1, json.Count);
            using var document = JsonDocument.Parse(File.ReadAllText(jsonPath));
            Assert.Equal(1, document.RootElement.GetArrayLength());
            Assert.Equal("CCS enable", document.RootElement[0].GetProperty("Action").GetString());

            Assert.True(csv.Ok);
            Assert.Contains("CCS enable", File.ReadAllText(csvPath));
        }
        finally
        {
            ChangeJournalService.FilePath = original;
            if (Directory.Exists(folder)) Directory.Delete(folder, recursive: true);
        }
    }
}
