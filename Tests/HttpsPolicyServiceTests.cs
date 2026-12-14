using System.Xml.Linq;
using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;
using Xunit;

namespace MicronIISSSLManager.Tests;

public sealed class HttpsPolicyServiceTests
{
    private static readonly HttpsPolicyOptions Both = new(AddHsts: true, AddRedirect: true);
    private static readonly HttpsPolicyOptions HstsOnly = new(AddHsts: true, AddRedirect: false);

    [Fact]
    public void MissingFileIsCreatedWithHstsAndRedirect()
    {
        using var folder = new TempFolder();
        var service = new HttpsPolicyService();

        var preview = service.Inspect("Portal", folder.Site, Both);
        Assert.True(preview.Ok, preview.Error);
        Assert.False(preview.FileExists);
        Assert.Contains("max-age=31536000", preview.UpdatedText, StringComparison.Ordinal);
        Assert.Contains(HttpsPolicyService.RedirectRuleName, preview.UpdatedText, StringComparison.Ordinal);

        var result = service.Apply(preview, Both, folder.Backups);

        Assert.True(result.Ok, result.Error);
        Assert.True(File.Exists(preview.WebConfigPath));
        var written = XDocument.Load(preview.WebConfigPath);
        Assert.Single(written.Descendants("add"), e => (string?)e.Attribute("name") == HttpsPolicyService.HstsHeaderName);
        Assert.Single(written.Descendants("rule"), e => (string?)e.Attribute("name") == HttpsPolicyService.RedirectRuleName);
        Assert.NotNull(result.Backup);
        Assert.False(result.Backup!.PreviouslyExisted);
        Assert.True(result.Backup.ReadBackOk);
    }

    [Fact]
    public void ExistingSettingsStayInPlace()
    {
        using var folder = new TempFolder();
        File.WriteAllText(folder.WebConfig, """
            <?xml version="1.0" encoding="utf-8"?>
            <configuration>
              <system.webServer>
                <defaultDocument>
                  <files>
                    <add value="index.html" />
                  </files>
                </defaultDocument>
                <httpProtocol>
                  <customHeaders>
                    <add name="X-App" value="portal" />
                  </customHeaders>
                </httpProtocol>
              </system.webServer>
            </configuration>
            """);

        var service = new HttpsPolicyService();
        var preview = service.Inspect("Portal", folder.Site, Both);
        Assert.True(preview.Ok, preview.Error);

        var result = service.Apply(preview, Both, folder.Backups);

        Assert.True(result.Ok, result.Error);
        var written = XDocument.Load(preview.WebConfigPath);
        Assert.Contains(written.Descendants("add"), e => (string?)e.Attribute("name") == "X-App");
        Assert.Contains(written.Descendants("add"), e => (string?)e.Attribute("value") == "index.html");
        Assert.Contains(written.Descendants("add"), e => (string?)e.Attribute("name") == HttpsPolicyService.HstsHeaderName);
    }

    [Fact]
    public void BackupIsReadBackAndMatchesTheOriginal()
    {
        using var folder = new TempFolder();
        var original = "<configuration><system.webServer /></configuration>";
        File.WriteAllText(folder.WebConfig, original);

        var service = new HttpsPolicyService();
        var preview = service.Inspect("Portal", folder.Site, Both);
        var result = service.Apply(preview, Both, folder.Backups);

        Assert.True(result.Ok, result.Error);
        var backup = Assert.IsType<WebConfigBackupRecord>(result.Backup);
        Assert.True(backup.PreviouslyExisted);
        Assert.True(backup.ReadBackOk, backup.ReadBackNote);
        Assert.True(File.Exists(backup.BackupPath));
        Assert.Equal(original, File.ReadAllText(backup.BackupPath));
        Assert.Equal(
            Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(backup.BackupPath))),
            backup.Sha256);
        Assert.True(File.Exists(backup.FilePath));
    }

    [Fact]
    public void SecondApplyKeepsOneRedirectRule()
    {
        using var folder = new TempFolder();
        var service = new HttpsPolicyService();

        var first = service.Inspect("Portal", folder.Site, Both);
        Assert.True(service.Apply(first, Both, folder.Backups).Ok);

        var second = service.Inspect("Portal", folder.Site, Both);
        Assert.True(second.HasHsts);
        Assert.True(second.HasRedirect);
        var result = service.Apply(second, Both, folder.Backups);

        Assert.True(result.Ok, result.Error);
        var written = XDocument.Load(second.WebConfigPath);
        Assert.Single(written.Descendants("rule"), e => (string?)e.Attribute("name") == HttpsPolicyService.RedirectRuleName);
    }

    [Fact]
    public void HstsOnlyIsAcceptedWithoutARedirectRule()
    {
        using var folder = new TempFolder();
        var service = new HttpsPolicyService();

        var preview = service.Inspect("Portal", folder.Site, HstsOnly);
        var result = service.Apply(preview, HstsOnly, folder.Backups);

        Assert.True(result.Ok, result.Error);
        var written = XDocument.Load(preview.WebConfigPath);
        Assert.Contains(written.Descendants("add"), e => (string?)e.Attribute("name") == HttpsPolicyService.HstsHeaderName);
        Assert.Empty(written.Descendants("rule"));
    }

    [Fact]
    public void InvalidXmlIsRejectedBeforeAnyWrite()
    {
        using var folder = new TempFolder();
        var broken = "<configuration><system.webServer></configuration>";
        File.WriteAllText(folder.WebConfig, broken);

        var preview = new HttpsPolicyService().Inspect("Portal", folder.Site, Both);

        Assert.False(preview.Ok);
        Assert.Contains("not valid XML", preview.Error, StringComparison.Ordinal);
        Assert.Equal(broken, File.ReadAllText(folder.WebConfig));
    }

    [Fact]
    public void NoChangeSelectedIsRejected()
    {
        using var folder = new TempFolder();

        var preview = new HttpsPolicyService().Inspect("Portal", folder.Site, new HttpsPolicyOptions(false, false));

        Assert.False(preview.Ok);
        Assert.Contains("Select at least one change", preview.Error, StringComparison.Ordinal);
    }

    [Fact]
    public void MissingSiteFolderIsReported()
    {
        using var folder = new TempFolder();
        var missing = Path.Combine(folder.Site, "not-there");

        var preview = new HttpsPolicyService().Inspect("Portal", missing, Both);

        Assert.False(preview.Ok);
        Assert.Contains("does not exist", preview.Error, StringComparison.Ordinal);
    }

    private sealed class TempFolder : IDisposable
    {
        private readonly string _root = Path.Combine(
            Path.GetTempPath(), "micron-webconfig-" + Guid.NewGuid().ToString("N"));

        public TempFolder() => Directory.CreateDirectory(_root);

        public string Site
        {
            get
            {
                var path = Path.Combine(_root, "site");
                Directory.CreateDirectory(path);
                return path;
            }
        }

        public string WebConfig => Path.Combine(Site, "web.config");

        public string Backups
        {
            get
            {
                var path = Path.Combine(_root, "backups");
                Directory.CreateDirectory(path);
                return path;
            }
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
    }
}
