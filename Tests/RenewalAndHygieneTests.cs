using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;
using Xunit;

namespace MicronIISSSLManager.Tests;

public sealed class RenewalAndHygieneTests
{
    private static readonly DateTime Now = new(2026, 12, 14);

    private static BindingRecord Binding(string host, string thumbprint, string expiry) => new()
    {
        SiteName = "Shop",
        SiteId = 1,
        Protocol = "https",
        BindingInformation = $"*:443:{host}",
        HostName = host,
        Port = 443,
        SslFlags = 1,
        CertificateThumbprint = thumbprint,
        CertificateStore = "My",
        CertificateStatus = "Valid",
        CertificateSubject = $"CN={host}",
        CertificateExpiry = expiry
    };

    [Fact]
    public void BindingInsideTheWindowIsDue()
    {
        var bindings = new[] { Binding("shop.example.com", "AB", Now.AddDays(10).ToString("yyyy-MM-dd")) };

        var rows = RenewalService.Build(bindings, Array.Empty<CcsBindingResolution>(), Array.Empty<CcsCertificateFile>(), Now, 30);

        var row = Assert.Single(rows);
        Assert.Equal("Yes", row.Due);
        Assert.Contains("shop.example.com", row.HostName);
    }

    [Fact]
    public void BindingOutsideTheWindowIsNotDue()
    {
        var bindings = new[] { Binding("shop.example.com", "AB", Now.AddDays(200).ToString("yyyy-MM-dd")) };

        var rows = RenewalService.Build(bindings, Array.Empty<CcsBindingResolution>(), Array.Empty<CcsCertificateFile>(), Now, 30);

        var row = Assert.Single(rows);
        Assert.Equal("No", row.Due);
    }

    [Fact]
    public void ExpiredCertificateNotUsedByIisIsReportedExpiredUnused()
    {
        var certs = new[]
        {
            new CertificateRecord { Thumbprint = "CD", Subject = "CN=old", DnsNames = "old.example.com", NotAfter = "2020-01-01", StoreName = "My" },
            new CertificateRecord { Thumbprint = "AB", Subject = "CN=shop.example.com", DnsNames = "shop.example.com", NotAfter = "2027-01-01", StoreName = "My" }
        };
        var bindings = new[] { Binding("shop.example.com", "AB", "2027-01-01") };

        var rows = CertificateHygieneService.Analyze(certs, bindings, new HttpSysSslDiscovery(), Now);

        Assert.Equal("Expired (unused)", Assert.Single(rows, r => r.Thumbprint == "CD").Usage);
        Assert.StartsWith("In use", Assert.Single(rows, r => r.Thumbprint == "AB").Usage);
    }
}
