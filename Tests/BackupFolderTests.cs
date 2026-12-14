using System.Text.Json;
using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;
using Xunit;

namespace MicronIISSSLManager.Tests;

/// <summary>
/// Web.config backups share the backup folder with binding records. They must not appear as blank
/// binding rows, but retention pruning must delete them with their copies.
/// </summary>
public sealed class BackupFolderTests : IDisposable
{
    private readonly string _root = Path.Combine(
        Path.GetTempPath(), "micron-backupfolder-" + Guid.NewGuid().ToString("N"));

    private string Folder => Path.Combine(_root, "backups");

    public BackupFolderTests()
    {
        Directory.CreateDirectory(Folder);
        File.WriteAllText(Path.Combine(_root, "applicationHost.config"), "<configuration />");
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(_root, recursive: true);
        }
        catch (IOException)
        {
            // A locked temp file should not fail the test.
        }
    }

    [Fact]
    public void WebConfigRecordsAreNotListedAsBindingBackups()
    {
        WriteWebConfigRecord("old", DateTime.UtcNow.AddDays(-90), saveCopy: true);
        var backups = new BackupService(Folder, Path.Combine(_root, "applicationHost.config"));

        var rows = backups.GetBackups(out var warnings);

        Assert.Empty(rows);
        Assert.Empty(warnings);
    }

    [Fact]
    public void BindingBackupsStayInTheListNextToWebConfigRecords()
    {
        WriteWebConfigRecord("old", DateTime.UtcNow.AddDays(-1), saveCopy: true);
        var backups = new BackupService(Folder, Path.Combine(_root, "applicationHost.config"));
        backups.CreateBackup(new BindingRecord
        {
            SiteName = "Portal",
            SiteId = 1,
            Protocol = "https",
            BindingInformation = "*:443:portal.example.com"
        }, null, "", 1);

        var rows = backups.GetBackups(out _);

        var row = Assert.Single(rows);
        Assert.Equal("Portal", row.SiteName);
        Assert.Equal("*:443:portal.example.com", row.BindingInformation);
    }

    [Fact]
    public void PruneDeletesOldWebConfigRecordsWithTheirCopies()
    {
        var old = WriteWebConfigRecord("old", DateTime.UtcNow.AddDays(-60), saveCopy: true);
        var recent = WriteWebConfigRecord("recent", DateTime.UtcNow.AddDays(-2), saveCopy: true);
        var backups = new BackupService(Folder, Path.Combine(_root, "applicationHost.config"));

        var result = backups.PruneOldBackups(retentionDays: 30, keepMinPerTarget: 1);

        Assert.Equal(1, result.RemovedRecords);
        Assert.Equal(2, result.RemovedFiles);
        Assert.False(File.Exists(old.FilePath));
        Assert.False(File.Exists(old.BackupPath));
        Assert.True(File.Exists(recent.FilePath));
        Assert.True(File.Exists(recent.BackupPath));
    }

    [Fact]
    public void PruneKeepsTheNewestWebConfigRecordPerSite()
    {
        var older = WriteWebConfigRecord("older", DateTime.UtcNow.AddDays(-60), saveCopy: true);
        var newest = WriteWebConfigRecord("newest", DateTime.UtcNow.AddDays(-50), saveCopy: true);
        var backups = new BackupService(Folder, Path.Combine(_root, "applicationHost.config"));

        backups.PruneOldBackups(retentionDays: 30, keepMinPerTarget: 1);

        Assert.False(File.Exists(older.FilePath));
        Assert.True(File.Exists(newest.FilePath));
    }

    private WebConfigBackupRecord WriteWebConfigRecord(string suffix, DateTime createdUtc, bool saveCopy)
    {
        var json = Path.Combine(Folder, $"webconfig-{suffix}-{Guid.NewGuid():N}.json");
        var copy = Path.Combine(Folder, $"webconfig-{suffix}-{Guid.NewGuid():N}-web.config");
        if (saveCopy)
            File.WriteAllText(copy, "<configuration><system.webServer /></configuration>");

        var record = new WebConfigBackupRecord(
            json,
            createdUtc.ToLocalTime(),
            createdUtc,
            "Portal",
            Path.Combine(_root, "site", "web.config"),
            copy,
            true,
            "AABB",
            true,
            "read back");

        File.WriteAllText(json, JsonSerializer.Serialize(record));
        return record;
    }
}
