using System.Net;
using System.Net.Http;
using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;
using Microsoft.Web.Administration;
using Xunit;

namespace MicronIISSSLManager.LabTests;

/// <summary>
/// Writes against a real IIS. Each test makes its own temporary site and removes it afterwards.
/// They run only when MICRON_IIS_LAB=1 and the workflow has installed IIS and URL Rewrite.
/// </summary>
public sealed class IisWriteTests
{
    [IisLabFact]
    public void SiteBindingCreateAndRemoveAreVisibleToDiscovery()
    {
        var name = "MicronLab-" + Guid.NewGuid().ToString("N")[..10];
        var root = Path.Combine(Path.GetTempPath(), name);
        Directory.CreateDirectory(root);
        var port = LabSite.FreePort();

        using (var manager = new ServerManager())
        {
            var site = manager.Sites.Add(name, "http", $"*:{port}:", root);
            manager.CommitChanges();

            try
            {
                var rows = new IisService().GetPlainHttpBindings();
                var row = Assert.Single(rows, r => r.SiteName == name);
                Assert.Equal(port, row.Port);
                Assert.Equal(root, row.PhysicalPath);
            }
            finally
            {
                manager.Sites.Remove(site);
                manager.CommitChanges();
            }
        }

        var after = new IisService().GetPlainHttpBindings();
        Assert.DoesNotContain(after, r => r.SiteName == name);

        if (Directory.Exists(root))
            Directory.Delete(root, recursive: true);
    }

    [IisLabFact]
    public async Task RedirectAndHstsAreWrittenToTheLiveSite()
    {
        Assert.True(UrlRewriteInstalled(), "The IIS URL Rewrite module is not installed. Run Lab/Setup-IisLab.cmd on the runner.");

        using var site = LabSite.Create();
        var service = new HttpsPolicyService();
        var options = new HttpsPolicyOptions(AddHsts: true, AddRedirect: true);

        var preview = service.Inspect(site.Name, site.Root, options);
        Assert.True(preview.Ok, preview.Error);

        var result = service.Apply(preview, options, Path.Combine(site.Root, ".backup"));
        Assert.True(result.Ok, result.Error);
        Assert.True(result.Backup?.ReadBackOk);

        var webConfig = File.ReadAllText(Path.Combine(site.Root, "web.config"));
        Assert.Contains(HttpsPolicyService.HstsHeaderName, webConfig, StringComparison.Ordinal);
        Assert.Contains(HttpsPolicyService.RedirectRuleName, webConfig, StringComparison.Ordinal);
        Assert.StartsWith("<?xml", webConfig, StringComparison.Ordinal);

        using var handler = new HttpClientHandler { AllowAutoRedirect = false };
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15) };
        using var response = await client.GetAsync($"http://127.0.0.1:{site.Port}/");

        Assert.True(
            response.StatusCode is HttpStatusCode.MovedPermanently or HttpStatusCode.Found
                or HttpStatusCode.TemporaryRedirect or HttpStatusCode.PermanentRedirect,
            $"Expected a redirect, got {(int)response.StatusCode} {response.StatusCode}.");

        var location = response.Headers.Location?.ToString() ?? "";
        Assert.StartsWith("https://", location, StringComparison.OrdinalIgnoreCase);
    }

    [IisLabFact]
    public void CisChecklistAppliesTwoControlsAndPutsThePreviousValuesBack()
    {
        const string browseSection = "system.webServer/directoryBrowse";
        const string filteringSection = "system.webServer/security/requestFiltering";
        var backupFolder = Path.Combine(Path.GetTempPath(), "MicronLab-cis-" + Guid.NewGuid().ToString("N")[..10]);

        var originalBrowse = false;
        var originalRemoveServerHeader = false;
        var captured = false;

        try
        {
            using (var manager = new ServerManager())
            {
                var config = manager.GetApplicationHostConfiguration();
                originalBrowse = Convert.ToBoolean(config.GetSection(browseSection)["enabled"] ?? false);
                originalRemoveServerHeader = Convert.ToBoolean(config.GetSection(filteringSection)["removeServerHeader"] ?? false);
                captured = true;

                // Start from the state the CIS targets reject, so the apply has to change both values.
                config.GetSection(browseSection)["enabled"] = true;
                config.GetSection(filteringSection)["removeServerHeader"] = false;
                manager.CommitChanges();
            }

            var service = new CisIisBenchmarkService();
            var items = service.Inspect();

            var browsing = Assert.Single(items, item => item.Id == "1.3");
            var serverHeader = Assert.Single(items, item => item.Id == "3.12");
            Assert.Equal(CisIisBenchmarkService.NotCompliant, browsing.Status);
            Assert.Equal(CisIisBenchmarkService.NotCompliant, serverHeader.Status);

            browsing.Selected = true;
            serverHeader.Selected = true;

            var result = service.Apply(items, backupFolder);
            Assert.True(result.Ok, result.Error);
            Assert.Empty(result.StillNotCompliant);
            Assert.True(File.Exists(result.BackupPath), "The applicationHost.config backup is missing.");

            var after = service.Inspect();
            Assert.Equal(CisIisBenchmarkService.Compliant, after.Single(item => item.Id == "1.3").Status);
            Assert.Equal(CisIisBenchmarkService.Compliant, after.Single(item => item.Id == "3.12").Status);

            using (var check = new ServerManager())
            {
                var checkConfig = check.GetApplicationHostConfiguration();
                Assert.False(Convert.ToBoolean(checkConfig.GetSection(browseSection)["enabled"] ?? true));
                Assert.True(Convert.ToBoolean(checkConfig.GetSection(filteringSection)["removeServerHeader"] ?? false));
            }
        }
        finally
        {
            // Put the runner's own values back, even when an assertion above failed.
            if (captured)
            {
                using var restore = new ServerManager();
                var config = restore.GetApplicationHostConfiguration();
                config.GetSection(browseSection)["enabled"] = originalBrowse;
                config.GetSection(filteringSection)["removeServerHeader"] = originalRemoveServerHeader;
                restore.CommitChanges();
            }

            if (Directory.Exists(backupFolder))
                Directory.Delete(backupFolder, recursive: true);
        }

        if (!captured)
            return;

        using (var verify = new ServerManager())
        {
            var config = verify.GetApplicationHostConfiguration();
            Assert.Equal(originalBrowse, Convert.ToBoolean(config.GetSection(browseSection)["enabled"] ?? false));
            Assert.Equal(originalRemoveServerHeader,
                Convert.ToBoolean(config.GetSection(filteringSection)["removeServerHeader"] ?? false));
        }
    }

    [IisLabFact]
    public void SiteBindingServiceAddsAndRemovesOneBindingWithBackupAndJournal()
    {
        using var site = LabSite.Create();
        var backupFolder = Path.Combine(Path.GetTempPath(), site.Name + "-binding-backups");
        var journalPath = Path.Combine(Path.GetTempPath(), site.Name + "-journal.jsonl");
        var previousJournalPath = ChangeJournalService.FilePath;
        var backups = new BackupService(backupFolder);
        var service = new SiteBindingService();
        var port = LabSite.FreePort();

        try
        {
            ChangeJournalService.FilePath = journalPath;

            var createPreview = service.InspectCreate(site.Name, "https", "*", port, "");
            Assert.True(createPreview.Ok, createPreview.Error);

            var added = service.Create(createPreview, backups);
            Assert.True(added.Ok, added.Error);
            var createBackup = Assert.IsType<BindingBackupRecord>(added.Backup);
            Assert.True(File.Exists(createBackup.FilePath));
            Assert.True(File.Exists(createBackup.ConfigBackupPath), "The applicationHost.config copy is missing.");

            var row = Assert.Single(
                new IisService().GetHttpsBindings(),
                r => r.SiteName == site.Name && r.Port == port);
            Assert.Equal($"*:{port}:", row.BindingInformation);
            Assert.Contains(
                ChangeJournalService.Read(),
                e => e.Action == SiteBindingService.CreateAction && e.Result == "Succeeded");

            var removePreview = service.InspectRemove(site.Name, "https", row.BindingInformation);
            Assert.True(removePreview.Ok, removePreview.Error);

            var removed = service.Remove(removePreview, backups);
            Assert.True(removed.Ok, removed.Error);
            var removeBackup = Assert.IsType<BindingBackupRecord>(removed.Backup);
            Assert.True(File.Exists(removeBackup.ConfigBackupPath), "The applicationHost.config copy is missing.");

            Assert.DoesNotContain(
                new IisService().GetHttpsBindings(),
                r => r.SiteName == site.Name && r.Port == port);
            Assert.Contains(
                ChangeJournalService.Read(),
                e => e.Action == SiteBindingService.RemoveAction && e.Result == "Succeeded");

            // The remove record must be able to add the binding back.
            var rollback = new RollbackService().Restore(removeBackup);
            Assert.True(rollback.Succeeded, rollback.Describe());
            Assert.Contains(
                new IisService().GetHttpsBindings(),
                r => r.SiteName == site.Name && r.Port == port);
        }
        finally
        {
            ChangeJournalService.FilePath = previousJournalPath;
            if (File.Exists(journalPath))
                File.Delete(journalPath);
            if (Directory.Exists(backupFolder))
                Directory.Delete(backupFolder, recursive: true);
        }
    }

    [IisLabFact]
    public void SiteBindingServiceRefusesABindingAddedAfterThePreview()
    {
        using var site = LabSite.Create();
        var backupFolder = Path.Combine(Path.GetTempPath(), site.Name + "-binding-backups");
        var backups = new BackupService(backupFolder);
        var service = new SiteBindingService();
        var port = LabSite.FreePort();

        try
        {
            var preview = service.InspectCreate(site.Name, "https", "*", port, "");
            Assert.True(preview.Ok, preview.Error);

            // Another editor adds the same binding between the preview and the write.
            using (var manager = new ServerManager())
            {
                var target = manager.Sites.First(s => s.Id == site.SiteId);
                target.Bindings.Add(preview.BindingInformation, "https");
                manager.CommitChanges();
            }

            var result = service.Create(preview, backups);

            Assert.False(result.Ok);
            Assert.Contains("changed after the preview", result.Error, StringComparison.Ordinal);
            Assert.Null(result.Backup);
            Assert.False(
                Directory.Exists(backupFolder) && Directory.EnumerateFiles(backupFolder).Any(),
                "A refused write must not leave a backup behind.");

            // The refused write must not touch the binding that the other editor added.
            Assert.Contains(
                new IisService().GetHttpsBindings(),
                r => r.SiteName == site.Name && r.Port == port);
        }
        finally
        {
            if (Directory.Exists(backupFolder))
                Directory.Delete(backupFolder, recursive: true);
        }
    }

    [IisLabFact]
    public void ApplyAndRestoreReturnTheOriginalWebConfigBytes()
    {
        Assert.True(UrlRewriteInstalled(), "The IIS URL Rewrite module is not installed. Run Lab/Setup-IisLab.cmd on the runner.");

        using var site = LabSite.Create();
        var webConfigPath = Path.Combine(site.Root, "web.config");
        var original = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n<configuration>\r\n  <system.webServer>\r\n    <defaultDocument>\r\n      <files>\r\n        <add value=\"index.html\" />\r\n      </files>\r\n    </defaultDocument>\r\n  </system.webServer>\r\n</configuration>\r\n";
        File.WriteAllText(webConfigPath, original, new System.Text.UTF8Encoding(false));
        var originalBytes = File.ReadAllBytes(webConfigPath);

        var service = new HttpsPolicyService();
        var options = new HttpsPolicyOptions(AddHsts: true, AddRedirect: true);
        var backupFolder = Path.Combine(Path.GetTempPath(), site.Name + "-backups");

        try
        {
            var preview = service.Inspect(site.Name, site.Root, options);
            Assert.True(preview.Ok, preview.Error);

            var applied = service.Apply(preview, options, backupFolder);
            Assert.True(applied.Ok, applied.Error);
            var backup = Assert.IsType<WebConfigBackupRecord>(applied.Backup);
            Assert.True(backup.ReadBackOk, backup.ReadBackNote);
            Assert.True(backup.PreviouslyExisted);
            Assert.NotEqual(Convert.ToHexString(originalBytes), Convert.ToHexString(File.ReadAllBytes(webConfigPath)));

            var records = service.GetBackups(backupFolder, webConfigPath, out var warnings);
            Assert.Empty(warnings);
            var record = Assert.Single(records);

            var restored = service.Restore(record);
            Assert.True(restored.Ok, restored.Error);
            Assert.Equal(originalBytes, File.ReadAllBytes(webConfigPath));
            Assert.Equal(original, File.ReadAllText(webConfigPath));
        }
        finally
        {
            if (Directory.Exists(backupFolder))
                Directory.Delete(backupFolder, recursive: true);
        }
    }

    [IisLabFact]
    public void LiveSiteRefusesToWriteWhenTheFileChangedAfterThePreview()
    {
        Assert.True(UrlRewriteInstalled(), "The IIS URL Rewrite module is not installed. Run Lab/Setup-IisLab.cmd on the runner.");

        using var site = LabSite.Create();
        var webConfigPath = Path.Combine(site.Root, "web.config");
        File.WriteAllText(webConfigPath, "<configuration><system.webServer /></configuration>");

        var service = new HttpsPolicyService();
        var options = new HttpsPolicyOptions(AddHsts: true, AddRedirect: true);
        var backupFolder = Path.Combine(Path.GetTempPath(), site.Name + "-backups");

        try
        {
            var preview = service.Inspect(site.Name, site.Root, options);
            Assert.True(preview.Ok, preview.Error);

            // Another editor saves the file between the preview and the apply.
            const string edited = "<configuration><system.webServer><httpProtocol /></system.webServer></configuration>";
            File.WriteAllText(webConfigPath, edited);

            var result = service.Apply(preview, options, backupFolder);

            Assert.False(result.Ok);
            Assert.Contains("changed after the preview", result.Error, StringComparison.Ordinal);
            Assert.Null(result.Backup);
            Assert.Equal(edited, File.ReadAllText(webConfigPath));
            Assert.False(Directory.Exists(backupFolder) && Directory.EnumerateFiles(backupFolder).Any(),
                "A refused write must not leave a backup behind.");
        }
        finally
        {
            if (Directory.Exists(backupFolder))
                Directory.Delete(backupFolder, recursive: true);
        }
    }

    [IisLabFact]
    public void SchannelModernProfileCanBeAppliedAndRestored()
    {
        Assert.True(
            string.Equals(Environment.GetEnvironmentVariable("MICRON_IIS_LAB_ALLOW_SCHANNEL"), "1", StringComparison.Ordinal),
            "Set MICRON_IIS_LAB_ALLOW_SCHANNEL=1 only on a disposable lab runner. This test changes machine-wide SCHANNEL values and puts them back.");

        var store = new WindowsRegistryStore();
        var profile = TlsHardeningService.ModernProfile();
        var backup = TlsHardeningService.CreateBackup(profile, store);

        try
        {
            var (applied, error) = TlsHardeningService.Apply(profile, store);
            Assert.Equal(profile.Count, applied);
            Assert.Equal("", error);
            Assert.Empty(TlsHardeningService.Verify(profile, store));
            Assert.Null(TlsHardeningService.Audit(store));
        }
        finally
        {
            var (_, restoreError) = TlsHardeningService.Restore(backup, store);
            Assert.Equal("", restoreError);
        }

        Assert.Empty(TlsHardeningService.VerifyBackup(backup, store));
    }

    private static bool UrlRewriteInstalled() =>
        Directory.Exists(Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "IIS",
            "URL Rewrite")) ||
        Microsoft.Win32.Registry.LocalMachine.OpenSubKey(
            @"SOFTWARE\Microsoft\IIS Extensions\URL Rewrite") is not null;
}
