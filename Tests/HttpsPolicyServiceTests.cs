using System.Text;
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
        Assert.Contains(written.Descendants("conditions").Elements("add"),
            e => (string?)e.Attribute("input") == "{REQUEST_URI}" &&
                 (string?)e.Attribute("pattern") == @"^/\.well-known/acme-challenge/" &&
                 (string?)e.Attribute("negate") == "true");
    }

    [Fact]
    public void RedirectCanOptOutOfAcmeChallengeExclusion()
    {
        using var folder = new TempFolder();
        var service = new HttpsPolicyService();
        var noExclusion = new HttpsPolicyOptions(AddHsts: false, AddRedirect: true, AllowAcmeHttpChallenge: false);

        var preview = service.Inspect("Portal", folder.Site, noExclusion);
        Assert.True(preview.Ok, preview.Error);
        Assert.DoesNotContain("acme-challenge", preview.UpdatedText, StringComparison.OrdinalIgnoreCase);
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

    [Fact]
    public void XmlDeclarationIsKept()
    {
        using var folder = new TempFolder();
        File.WriteAllText(folder.WebConfig, """
            <?xml version="1.0" encoding="utf-8"?>
            <configuration><system.webServer /></configuration>
            """);

        var preview = new HttpsPolicyService().Inspect("Portal", folder.Site, Both);

        Assert.StartsWith("<?xml version=\"1.0\" encoding=\"utf-8\"?>", preview.UpdatedText, StringComparison.Ordinal);
    }

    [Fact]
    public void ApplyRefusesAFileChangedAfterThePreview()
    {
        using var folder = new TempFolder();
        File.WriteAllText(folder.WebConfig, "<configuration><system.webServer /></configuration>");
        var service = new HttpsPolicyService();
        var preview = service.Inspect("Portal", folder.Site, Both);

        const string edited = "<configuration><system.webServer><httpProtocol /></system.webServer></configuration>";
        File.WriteAllText(folder.WebConfig, edited);

        var result = service.Apply(preview, Both, folder.Backups);

        Assert.False(result.Ok);
        Assert.Contains("changed after the preview", result.Error, StringComparison.Ordinal);
        Assert.Equal(edited, File.ReadAllText(folder.WebConfig));
        Assert.Null(result.Backup);
    }

    [Fact]
    public void ApplyRefusesAFileCreatedAfterAnEmptyPreview()
    {
        using var folder = new TempFolder();
        var service = new HttpsPolicyService();
        var preview = service.Inspect("Portal", folder.Site, Both);
        File.WriteAllText(folder.WebConfig, "<configuration />");

        var result = service.Apply(preview, Both, folder.Backups);

        Assert.False(result.Ok);
        Assert.Contains("created after the preview", result.Error, StringComparison.Ordinal);
    }

    [Fact]
    public void RestorePutsTheOriginalFileBackAndReadsItBack()
    {
        using var folder = new TempFolder();
        var original = "<configuration><system.webServer><defaultDocument><files><add value=\"home.html\" /></files></defaultDocument></system.webServer></configuration>";
        File.WriteAllText(folder.WebConfig, original);
        var service = new HttpsPolicyService();

        var preview = service.Inspect("Portal", folder.Site, Both);
        var applied = service.Apply(preview, Both, folder.Backups);
        Assert.True(applied.Ok, applied.Error);
        var backup = Assert.IsType<WebConfigBackupRecord>(applied.Backup);

        var records = service.GetBackups(folder.Backups, folder.WebConfig, out var warnings);
        Assert.Empty(warnings);
        Assert.Single(records);

        var result = service.Restore(backup);

        Assert.True(result.Ok, result.Error);
        Assert.Equal(original, File.ReadAllText(folder.WebConfig));
        Assert.Contains("SHA-256", result.Detail, StringComparison.Ordinal);
    }

    [Fact]
    public void RestoreRemovesAFileThatDidNotExistBefore()
    {
        using var folder = new TempFolder();
        var service = new HttpsPolicyService();

        var preview = service.Inspect("Portal", folder.Site, Both);
        var applied = service.Apply(preview, Both, folder.Backups);
        Assert.True(applied.Ok, applied.Error);
        var backup = Assert.IsType<WebConfigBackupRecord>(applied.Backup);
        Assert.True(File.Exists(folder.WebConfig));

        var result = service.Restore(backup);

        Assert.True(result.Ok, result.Error);
        Assert.False(File.Exists(folder.WebConfig));
    }

    [Fact]
    public void RestoreRefusesATamperedBackupAndLeavesTheFileAlone()
    {
        using var folder = new TempFolder();
        File.WriteAllText(folder.WebConfig, "<configuration><system.webServer /></configuration>");
        var service = new HttpsPolicyService();

        var preview = service.Inspect("Portal", folder.Site, Both);
        var applied = service.Apply(preview, Both, folder.Backups);
        var backup = Assert.IsType<WebConfigBackupRecord>(applied.Backup);
        var appliedText = File.ReadAllText(folder.WebConfig);

        File.AppendAllText(backup.BackupPath, "tampered");

        var result = service.Restore(backup);

        Assert.False(result.Ok);
        Assert.Contains("does not match its recorded hash", result.Error, StringComparison.Ordinal);
        Assert.Equal(appliedText, File.ReadAllText(folder.WebConfig));
    }

    [Fact]
    public void RecordThatFailedItsBackupCheckIsNotRestored()
    {
        using var folder = new TempFolder();
        File.WriteAllText(folder.WebConfig, "<configuration><system.webServer /></configuration>");
        var service = new HttpsPolicyService();
        var preview = service.Inspect("Portal", folder.Site, Both);
        var applied = service.Apply(preview, Both, folder.Backups);
        var backup = Assert.IsType<WebConfigBackupRecord>(applied.Backup);
        var appliedText = File.ReadAllText(folder.WebConfig);

        var result = service.Restore(backup with { ReadBackOk = false });

        Assert.False(result.Ok);
        Assert.Contains("read-back check", result.Error, StringComparison.Ordinal);
        Assert.Equal(appliedText, File.ReadAllText(folder.WebConfig));
    }

    [Fact]
    public void GetBackupsIgnoresOtherFilesAndReportsABrokenRecord()
    {
        using var folder = new TempFolder();
        File.WriteAllText(folder.WebConfig, "<configuration><system.webServer /></configuration>");
        var service = new HttpsPolicyService();
        var preview = service.Inspect("Portal", folder.Site, Both);
        Assert.True(service.Apply(preview, Both, folder.Backups).Ok);

        File.WriteAllText(Path.Combine(folder.Backups, "webconfig-broken.json"), "{ broken");

        var records = service.GetBackups(folder.Backups, folder.WebConfig, out var warnings);

        Assert.Single(records);
        Assert.Single(warnings);
    }

    [Fact]
    public void LegacyEncodingIsReadAndTheDeclarationBecomesUtf8()
    {
        using var folder = new TempFolder();
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
        var windows1252 = Encoding.GetEncoding(1252);
        const string original =
            "<?xml version=\"1.0\" encoding=\"windows-1252\"?>\r\n" +
            "<configuration>\r\n  <system.webServer>\r\n    <defaultDocument>\r\n      <files>\r\n" +
            "        <add value=\"café.html\" />\r\n" +
            "      </files>\r\n    </defaultDocument>\r\n  </system.webServer>\r\n</configuration>\r\n";
        File.WriteAllBytes(folder.WebConfig, windows1252.GetBytes(original));

        var service = new HttpsPolicyService();
        var preview = service.Inspect("Portal", folder.Site, Both);

        Assert.True(preview.Ok, preview.Error);
        Assert.Contains("café.html", preview.UpdatedText, StringComparison.Ordinal);
        Assert.Contains("encoding=\"utf-8\"", preview.UpdatedText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("windows-1252", preview.UpdatedText, StringComparison.OrdinalIgnoreCase);

        var result = service.Apply(preview, Both, folder.Backups);

        Assert.True(result.Ok, result.Error);
        var bytes = File.ReadAllBytes(folder.WebConfig);
        Assert.False(
            bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF,
            "The written file must not start with a UTF-8 byte-order mark.");

        var written = Encoding.UTF8.GetString(bytes);
        Assert.Contains("café.html", written, StringComparison.Ordinal);
        Assert.Contains("encoding=\"utf-8\"", written, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("windows-1252", written, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(HttpsPolicyService.HstsHeaderName, written, StringComparison.Ordinal);
    }

    [Fact]
    public void UnknownDeclaredEncodingIsRefusedBeforeAnyWrite()
    {
        using var folder = new TempFolder();
        const string text =
            "<?xml version=\"1.0\" encoding=\"x-no-such-encoding\"?><configuration><system.webServer /></configuration>";
        File.WriteAllBytes(folder.WebConfig, Encoding.ASCII.GetBytes(text));

        var preview = new HttpsPolicyService().Inspect("Portal", folder.Site, Both);

        Assert.False(preview.Ok);
        Assert.Contains("cannot read", preview.Error, StringComparison.Ordinal);
        Assert.Equal(text, File.ReadAllText(folder.WebConfig));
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
