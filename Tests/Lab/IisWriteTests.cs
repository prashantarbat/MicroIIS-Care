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
        Assert.True(UrlRewriteInstalled(), "The IIS URL Rewrite module is not installed. Run Lab/Setup-IisLab.ps1 on the runner.");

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

        using var handler = new HttpClientHandler { AllowAutoRedirect = false };
        using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15) };
        using var response = await client.GetAsync($"http://127.0.0.1:{site.Port}/");

        Assert.True(
            response.StatusCode is HttpStatusCode.MovedPermanently or HttpStatusCode.Found
                or HttpStatusCode.TemporaryRedirect or HttpStatusCode.PermanentRedirect,
            $"Expected a redirect, got {(int)response.StatusCode} {response.StatusCode}.");

        var location = response.Headers.Location?.ToString() ?? "";
        Assert.StartsWith("https://", location, StringComparison.OrdinalIgnoreCase);

        var servedHeader = response.Headers.TryGetValues(HttpsPolicyService.HstsHeaderName, out var values)
            ? string.Join(",", values)
            : "";
        Assert.Contains("max-age=", servedHeader, StringComparison.OrdinalIgnoreCase);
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
