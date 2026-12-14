using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;
using Xunit;

namespace MicronIISSSLManager.Tests;

public sealed class HttpsCoverageServiceTests
{
    private static BindingRecord Https(string site, string host, int port = 443) => new()
    {
        SiteName = site,
        SiteId = 1,
        Protocol = "https",
        BindingInformation = $"*:{port}:{host}",
        HostName = host,
        Port = port
    };

    private static PlainHttpBinding Http(string site, string host, int port = 80) => new()
    {
        SiteName = site,
        SiteId = 1,
        BindingInformation = $"*:{port}:{host}",
        HostName = host,
        Port = port
    };

    [Fact]
    public void SiteWithNoHttpsBindingIsReportedAsWarning()
    {
        var findings = HttpsCoverageService.Analyze(
            Array.Empty<BindingRecord>(),
            new[] { Http("Portal", "portal.example.com") });

        var finding = Assert.Single(findings);
        Assert.Equal("Warning", finding.Severity);
        Assert.Equal("No HTTPS binding", finding.Category);
        Assert.Equal("Portal", finding.Target);
        Assert.Contains("http://portal.example.com:80", finding.Message);
        Assert.Equal(FindingActionKind.OpenHttpCoverage, finding.ActionKind);
    }

    [Fact]
    public void SiteThatServesHttpsAndPlainHttpIsReported()
    {
        var findings = HttpsCoverageService.Analyze(
            new[] { Https("Portal", "portal.example.com") },
            new[] { Http("Portal", "portal.example.com"), Http("Portal", "www.example.com") });

        var finding = Assert.Single(findings);
        Assert.Equal("Warning", finding.Severity);
        Assert.Equal("Plain HTTP alongside HTTPS", finding.Category);
        Assert.Contains("1 website(s)", finding.Message);
        Assert.Contains("Portal", finding.Message);
        Assert.Equal(FindingActionKind.OpenHttpCoverage, finding.ActionKind);
    }

    [Fact]
    public void HttpsBindingOnAnotherSiteDoesNotCountAsCoverage()
    {
        var findings = HttpsCoverageService.Analyze(
            new[] { Https("Shop", "shop.example.com") },
            new[] { Http("Portal", "portal.example.com") });

        var finding = Assert.Single(findings);
        Assert.Equal("No HTTPS binding", finding.Category);
        Assert.Equal("Portal", finding.Target);
    }

    [Fact]
    public void LoopbackOnlyEndpointsAreReportedAsInfo()
    {
        var findings = HttpsCoverageService.Analyze(
            Array.Empty<BindingRecord>(),
            new[] { Http("Dev", "localhost", 8080), Http("Dev", "127.0.0.1", 8081) });

        var finding = Assert.Single(findings);
        Assert.Equal("Info", finding.Severity);
        Assert.Equal("Loopback HTTP endpoint", finding.Category);
        Assert.Contains("Dev", finding.Message);
    }

    [Fact]
    public void DescribeListsEachEndpointWithItsSiteContext()
    {
        var rows = HttpsCoverageService.Describe(
            new[] { Https("Shop", "shop.example.com") },
            new[]
            {
                Http("Shop", "shop.example.com"),
                Http("Portal", "portal.example.com"),
                Http("Dev", "localhost", 8080)
            });

        Assert.Equal(3, rows.Count);
        var shop = Assert.Single(rows, r => r.SiteName == "Shop");
        Assert.Equal("Yes", shop.Https);
        Assert.Equal("Plain HTTP alongside HTTPS", shop.Assessment);
        Assert.Equal("http://shop.example.com:80", shop.Endpoint);

        var portal = Assert.Single(rows, r => r.SiteName == "Portal");
        Assert.Equal("No", portal.Https);
        Assert.Equal("No HTTPS", portal.Assessment);

        var dev = Assert.Single(rows, r => r.SiteName == "Dev");
        Assert.Equal("Loopback only", dev.Assessment);
    }

    [Fact]
    public void SummaryCountsEndpointsAndSitesWithoutHttps()
    {
        var rows = HttpsCoverageService.Describe(
            new[] { Https("Shop", "shop.example.com") },
            new[]
            {
                Http("Shop", "shop.example.com"),
                Http("Portal", "portal.example.com"),
                Http("Portal", "www.example.com")
            });

        var summary = HttpsCoverageService.Summarize(rows);

        Assert.Contains("3 plain HTTP endpoint(s) on 2 site(s)", summary);
        Assert.Contains("1 site(s) have no HTTPS binding", summary);
    }

    [Fact]
    public void EmptyCoverageSaysNoPlainHttpEndpoints()
    {
        var summary = HttpsCoverageService.Summarize(Array.Empty<PlainHttpEndpointRow>());

        Assert.Contains("No plain HTTP endpoints found", summary);
    }

    [Fact]
    public void ManySitesWithHttpNextToHttpsProduceOneAggregateFinding()
    {
        var https = Enumerable.Range(1, 40).Select(i => Https($"Site{i}", $"site{i}.example.com")).ToList();
        var http = Enumerable.Range(1, 40).Select(i => Http($"Site{i}", $"site{i}.example.com")).ToList();

        var findings = HttpsCoverageService.Analyze(https, http);

        var finding = Assert.Single(findings);
        Assert.Equal("Warning", finding.Severity);
        Assert.Equal("Plain HTTP alongside HTTPS", finding.Category);
        Assert.Contains("40 website(s)", finding.Message);
        Assert.Contains("(+37 more)", finding.Message);
        Assert.Equal("", finding.SiteName);
    }

    [Fact]
    public void SitesWithoutHttpsAreDetailedOnlyUpToTheCap()
    {
        var http = Enumerable.Range(1, 8).Select(i => Http($"Site{i}", $"site{i}.example.com")).ToList();

        var findings = HttpsCoverageService.Analyze(Array.Empty<BindingRecord>(), http);

        Assert.Equal(HttpsCoverageService.MaxDetailedSites + 1, findings.Count);
        Assert.Equal(HttpsCoverageService.MaxDetailedSites, findings.Count(f => f.SiteName.Length > 0));
        var remainder = Assert.Single(findings, f => f.SiteName.Length == 0);
        Assert.Equal("Warning", remainder.Severity);
        Assert.Contains("3 more website(s)", remainder.Message);
    }

    [Fact]
    public void SitesThatAllRedirectToHttpsStopBeingWarnings()
    {
        var rows = HttpsCoverageService.Describe(
            new[] { Https("Shop", "shop.example.com") },
            new[] { Http("Shop", "shop.example.com"), Http("Dev", "localhost", 8080) });
        foreach (var row in rows)
            row.LiveCheck = "Redirects to HTTPS (301)";

        var findings = HttpsCoverageService.Analyze(rows);

        Assert.Empty(findings);
    }

    [Fact]
    public void AggregateSaysHowManyEndpointsServeContentAfterACheck()
    {
        var rows = HttpsCoverageService.Describe(
            new[] { Https("Shop", "shop.example.com") },
            new[] { Http("Shop", "shop.example.com"), Http("Shop", "www.example.com") });
        rows.Single(r => r.Endpoint == "http://shop.example.com:80").LiveCheck = "Redirects to HTTPS (301)";
        rows.Single(r => r.Endpoint == "http://www.example.com:80").LiveCheck = "Serves plain HTTP";

        var findings = HttpsCoverageService.Analyze(rows);

        var finding = Assert.Single(findings);
        Assert.Equal("Plain HTTP alongside HTTPS", finding.Category);
        Assert.Contains("2 of 2 endpoint(s) were checked", finding.Message);
        Assert.Contains("1 redirect to HTTPS", finding.Message);
        Assert.Contains("1 serve content", finding.Message);
    }

    [Fact]
    public void SiteWithoutHttpsThatRedirectsDropsOutOfTheWarnings()
    {
        var rows = HttpsCoverageService.Describe(
            Array.Empty<BindingRecord>(),
            new[] { Http("Legacy", "legacy.example.com") });
        rows[0].LiveCheck = "Redirects to HTTPS (308)";

        Assert.Empty(HttpsCoverageService.Analyze(rows));
    }

    [Fact]
    public void SiteThatServesHttpsOnlyProducesNoFinding()
    {
        var findings = HttpsCoverageService.Analyze(
            new[] { Https("Shop", "shop.example.com") },
            Array.Empty<PlainHttpBinding>());

        Assert.Empty(findings);
    }
}
