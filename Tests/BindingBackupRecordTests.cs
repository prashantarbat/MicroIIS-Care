using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;
using Xunit;

namespace MicronIISSSLManager.Tests;

/// <summary>
/// Binding add and remove records share the backup folder with assignment records. Each record must
/// keep its change and say what a restore will do.
/// </summary>
public sealed class BindingBackupRecordTests : IDisposable
{
    private readonly string _root = Path.Combine(
        Path.GetTempPath(), "micron-bindingrecords-" + Guid.NewGuid().ToString("N"));

    private string Folder => Path.Combine(_root, "backups");

    public BindingBackupRecordTests()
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
    public void AddAndRemoveRecordsKeepTheirChangeAndSayWhatTheyRestore()
    {
        var backups = new BackupService(Folder, Path.Combine(_root, "applicationHost.config"));

        backups.CreateBackup(
            new BindingRecord
            {
                SiteName = "Portal",
                SiteId = 7,
                Protocol = "https",
                BindingInformation = "*:8443:"
            },
            null, "", 0, null, BindingBackupActions.CreateBinding);

        backups.CreateBackup(
            new BindingRecord
            {
                SiteName = "Portal",
                SiteId = 7,
                Protocol = "http",
                BindingInformation = "*:8080:"
            },
            null, "", 0, null, BindingBackupActions.RemoveBinding);

        var rows = backups.GetBackups(out var warnings);
        Assert.Empty(warnings);
        Assert.Equal(2, rows.Count);

        BackupService.EvaluateHealth(rows, Array.Empty<CcsFileBackupRecord>());

        var added = Assert.Single(rows, r => r.BindingInformation == "*:8443:");
        Assert.Equal(BindingBackupActions.CreateBinding, added.Action);
        Assert.Equal("Create binding", added.ActionDisplay);
        Assert.Equal("Ready (removes the added binding)", added.Restorable);

        var removed = Assert.Single(rows, r => r.BindingInformation == "*:8080:");
        Assert.Equal(BindingBackupActions.RemoveBinding, removed.Action);
        Assert.Equal("Ready (adds the binding back)", removed.Restorable);
    }

    [Fact]
    public void RemoveRecordKeepsTheHttpSysMappingItRecorded()
    {
        var backups = new BackupService(Folder, Path.Combine(_root, "applicationHost.config"));
        var mapping = new HttpSysSslMapping
        {
            Key = "0.0.0.0:8443",
            IpAddress = "0.0.0.0",
            Port = 8443,
            CertificateThumbprint = "AABBCC",
            StoreName = "My",
            ApplicationId = "{00000000-0000-0000-0000-000000000000}"
        };

        backups.CreateBackup(
            new BindingRecord
            {
                SiteName = "Portal",
                SiteId = 7,
                Protocol = "https",
                BindingInformation = "*:8443:",
                IpAddress = "*",
                Port = 8443
            },
            null, "", 0, mapping, BindingBackupActions.RemoveBinding);

        var row = Assert.Single(backups.GetBackups(out _));

        Assert.Equal("0.0.0.0:8443", row.MappingKey);
        Assert.Equal("AABBCC", row.PreviousMappingThumbprint);
        Assert.Equal("My", row.PreviousMappingStore);
        Assert.Equal("{00000000-0000-0000-0000-000000000000}", row.PreviousMappingApplicationId);
        Assert.Contains("0.0.0.0:8443", row.MappingDisplay, StringComparison.Ordinal);
    }

    [Fact]
    public void RecordsWithNoPreviousStateSayThatThereIsNothingToRestore()
    {
        var older = new BindingBackupRecord { Action = "" };
        var assignment = new BindingBackupRecord { Action = BindingBackupActions.CertificateAssignment };

        BackupService.EvaluateHealth([older, assignment], Array.Empty<CcsFileBackupRecord>());

        Assert.Equal("Not recorded (older record)", older.ActionDisplay);
        Assert.Equal("Nothing to restore (older record, no previous state)", older.Restorable);
        Assert.Equal("Nothing to restore (no previous certificate recorded)", assignment.Restorable);
    }

    [Fact]
    public void ARecordWithoutAChangeIsShownAsACertificateAssignment()
    {
        var record = new BindingBackupRecord();

        Assert.Equal(BindingBackupActions.CertificateAssignment, record.Action);
        Assert.Equal("Certificate assignment", record.ActionDisplay);
    }
}
