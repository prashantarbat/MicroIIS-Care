using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;
using Xunit;

namespace MicronIISSSLManager.Tests;

public sealed class ServiceUpgradeTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"micron-upgrade-tests-{Guid.NewGuid():N}");

    [Fact]
    public void CertificateServiceSupportsIdnAndIpSanMatching()
    {
        using var rsa = RSA.Create(2048);
        var req = new CertificateRequest("CN=münchen.example", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddDnsName("xn--mnchen-3ya.example");
        san.AddIpAddress(IPAddress.Parse("10.10.10.5"));
        req.CertificateExtensions.Add(san.Build());

        using var cert = req.CreateSelfSigned(DateTimeOffset.Now.AddMinutes(-5), DateTimeOffset.Now.AddYears(1));

        Assert.True(CertificateService.CoversHost(cert, "münchen.example"));
        Assert.True(CertificateService.CoversHost(cert, "xn--mnchen-3ya.example"));
        Assert.True(CertificateService.CoversHost(cert, "10.10.10.5"));
        Assert.False(CertificateService.CoversHost(cert, "10.10.10.6"));
    }

    [Fact]
    public void TlsProbeEndpointCandidatesSkipAnyAndWildcardAddresses()
    {
        var anyV4 = new BindingRecord { IpAddress = "0.0.0.0", Port = 443 };
        var anyV6 = new BindingRecord { IpAddress = "[::]", Port = 443 };
        var star = new BindingRecord { IpAddress = "*", Port = 443 };
        var specific = new BindingRecord { IpAddress = "192.168.10.25", Port = 443 };

        Assert.DoesNotContain(IPAddress.Any, TlsProbeService.GetEndpointCandidates(anyV4));
        Assert.DoesNotContain(IPAddress.IPv6Any, TlsProbeService.GetEndpointCandidates(anyV6));
        Assert.Contains(IPAddress.Loopback, TlsProbeService.GetEndpointCandidates(star));
        Assert.Equal(IPAddress.Parse("192.168.10.25"), TlsProbeService.GetEndpointCandidates(specific)[0]);
    }

    [Fact]
    public void HttpSysParserDoesNotMisclassifyNumericPrefixAsIpAddress()
    {
        var warnings = new List<string>();
        var text = """
            Hostname:port : 12345:443
            Certificate Hash : 0123456789abcdef0123456789abcdef01234567
            Application ID : {4dc3e181-e14b-4a21-b022-59fc669b0914}
            Certificate Store Name : My
            """;

        var mappings = HttpSysService.ParseText(text, warnings);

        var single = Assert.Single(mappings);
        Assert.Equal(HttpSysMappingKind.HostnamePort, single.Kind);
        Assert.Equal("12345:443", single.Key);
    }

    [Fact]
    public void RenewalServiceIsolatesDuplicateBindingInformationAcrossSites()
    {
        var bindings = new List<BindingRecord>
        {
            new() { SiteName = "SiteA", BindingInformation = "*:443:shared.example", HostName = "shared.example", SslFlags = 3 },
            new() { SiteName = "SiteB", BindingInformation = "*:443:shared.example", HostName = "shared.example", SslFlags = 3 }
        };
        var ccsRows = new List<CcsBindingResolution>
        {
            new() { SiteName = "SiteA", BindingInformation = "*:443:shared.example", HostName = "shared.example", ExpectedFile = "shared.example.pfx", ResolvedFile = "shared.example.pfx", Ok = true, Status = "Resolved" },
            new() { SiteName = "SiteB", BindingInformation = "*:443:shared.example", HostName = "shared.example", ExpectedFile = "shared.example.pfx", ResolvedFile = "", Ok = false, Status = "Missing" }
        };
        var ccsFiles = new List<CcsCertificateFile>
        {
            new() { FileName = "shared.example.pfx", Thumbprint = "AABBCCDD", Expires = DateTime.Now.AddDays(90).ToString("yyyy-MM-dd") }
        };

        var rows = RenewalService.Build(bindings, ccsRows, ccsFiles, DateTime.Now, 30);

        var rowA = Assert.Single(rows, r => r.SiteName == "SiteA");
        var rowB = Assert.Single(rows, r => r.SiteName == "SiteB");
        Assert.Equal("No", rowA.Due);
        Assert.Equal("Unknown", rowB.Due);
    }

    [Fact]
    public void HtmlReportIncludesInteractiveFilterEncodedContentAndCcsSection()
    {
        Directory.CreateDirectory(_root);
        var path = Path.Combine(_root, "report.html");
        var snapshot = new ReportExportService.SnapshotInput(
            DateTime.Now,
            "WEB-01",
            [new BindingRecord { SiteName = "<Site&1>", BindingInformation = "*:443:app.example", CertificateStatus = "Expired" }],
            [new SslMappingRow { Endpoint = "app.example:443", EndpointType = "Hostname:port (SNI)", IisBinding = "<Site&1>", Status = "Matched" }],
            [new CertificateHygieneRow { Subject = "CN=app.example", NotAfter = "2025-01-01", HasPrivateKey = "Yes", Usage = "Expired (unused)", UsedBy = "(not referenced)", Thumbprint = "ABC123", CanRemove = true, IsExpired = true }],
            new CcsState { Availability = CcsAvailability.Enabled, Detail = "CCS enabled on \\\\fileserver\\ccs" },
            [new CcsBindingResolution { SiteName = "CcsSite", BindingInformation = "*:443:ccs.example", HostName = "ccs.example", ExpectedFile = "ccs.example.pfx", ResolvedFile = "ccs.example.pfx", Ok = true, Status = "Resolved" }],
            [new CcsCertificateFile { FileName = "ccs.example.pfx" }],
            [],
            ["[Critical] Expired certificate"]);

        ReportExportService.ExportHtml(path, snapshot);
        var html = File.ReadAllText(path);

        Assert.Contains("id=\"reportFilter\"", html);
        Assert.Contains("&lt;Site&amp;1&gt;", html);
        Assert.DoesNotContain("<Site&1>", html);
        Assert.Contains("Central Certificate Store (CCS)", html);
        Assert.Contains("LocalMachine Certificates &amp; Hygiene", html);
    }

    public void Dispose()
    {
        if (Directory.Exists(_root))
            Directory.Delete(_root, recursive: true);
    }
}
