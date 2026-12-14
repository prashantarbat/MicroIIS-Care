using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;
using Xunit;

namespace MicronIISSSLManager.Tests;

public sealed class SslMappingReconcilerTests
{
    private static BindingRecord Binding(string site, string host, string thumbprint) => new()
    {
        SiteName = site,
        SiteId = 1,
        Protocol = "https",
        BindingInformation = $"*:443:{host}",
        HostName = host,
        Port = 443,
        SslFlags = 1,
        CertificateThumbprint = thumbprint,
        CertificateStore = "My"
    };

    private static HttpSysSslMapping Mapping(string host, string thumbprint) => new()
    {
        Key = HttpSysSslMapping.HostKey(host, 443),
        Kind = HttpSysMappingKind.HostnamePort,
        HostName = host,
        Port = 443,
        CertificateThumbprint = thumbprint,
        StoreName = "My"
    };

    [Fact]
    public void MatchingCertificateIsClean()
    {
        var rows = SslMappingReconciler.Reconcile(
            new[] { Binding("Shop", "shop.example.com", "AB") },
            new HttpSysSslDiscovery { Mappings = [Mapping("shop.example.com", "AB")] },
            iisInventoryAvailable: true);

        var row = Assert.Single(rows);
        Assert.StartsWith("Matched", row.Status);
        Assert.False(SslMappingReconciler.IsIssue(row));
    }

    [Fact]
    public void DifferentHashIsAnIssue()
    {
        var rows = SslMappingReconciler.Reconcile(
            new[] { Binding("Shop", "shop.example.com", "AB") },
            new HttpSysSslDiscovery { Mappings = [Mapping("shop.example.com", "CD")] },
            iisInventoryAvailable: true);

        var row = Assert.Single(rows);
        Assert.False(row.Status.StartsWith("Matched", StringComparison.Ordinal));
        Assert.True(SslMappingReconciler.IsIssue(row));
    }

    [Fact]
    public void MappingWithoutIisBindingIsAnOrphan()
    {
        var rows = SslMappingReconciler.Reconcile(
            Array.Empty<BindingRecord>(),
            new HttpSysSslDiscovery { Mappings = [Mapping("left.example.com", "AB")] },
            iisInventoryAvailable: true);

        var row = Assert.Single(rows);
        Assert.Contains("no IIS binding uses this mapping", row.IisBinding);
        Assert.True(SslMappingReconciler.IsIssue(row));
    }

    [Fact]
    public void MissingIisInventoryMarksEveryRowUnreconciled()
    {
        var rows = SslMappingReconciler.Reconcile(
            Array.Empty<BindingRecord>(),
            new HttpSysSslDiscovery { Mappings = [Mapping("shop.example.com", "AB")] },
            iisInventoryAvailable: false);

        var row = Assert.Single(rows);
        Assert.Contains("IIS inventory unavailable", row.IisBinding);
        Assert.StartsWith("Not reconciled", row.Status);
    }
}
