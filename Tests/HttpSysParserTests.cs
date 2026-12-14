using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;
using Xunit;

namespace MicronIISSSLManager.Tests;

public sealed class HttpSysParserTests
{
    [Fact]
    public void JsonOutputBecomesOneMappingPerBinding()
    {
        const string json = """
            {
              "SslCertificateBindings": [
                {
                  "IpPort": "0.0.0.0:443",
                  "ConfigType": 1,
                  "SslHash": "q80=",
                  "SslCertStoreName": "My",
                  "GuidString": "{4dc3e181-e14b-4a21-b022-59fc669b0914}"
                }
              ]
            }
            """;
        var warnings = new List<string>();

        var mappings = HttpSysService.ParseJson(json, warnings);

        var mapping = Assert.Single(mappings);
        Assert.Equal(443, mapping.Port);
        Assert.Equal("abcd", mapping.CertificateThumbprint);
        Assert.Equal("My", mapping.StoreName);
        Assert.Empty(warnings);
    }

    [Fact]
    public void JsonWithoutTheBindingsArrayWarnsAndReturnsNothing()
    {
        var warnings = new List<string>();

        var mappings = HttpSysService.ParseJson("{}", warnings);

        Assert.Empty(mappings);
        Assert.Single(warnings);
    }

    [Fact]
    public void TextOutputKeepsHostAndIpEntriesSeparate()
    {
        const string text = """
            IP:port                      : 0.0.0.0:443
            Certificate Hash             : a1b2c3d4e5f60718293a4b5c6d7e8f9012345678
            Application ID               : {4dc3e181-e14b-4a21-b022-59fc669b0914}
            Certificate Store Name       : My

            Hostname:port                : portal.example.com:443
            Certificate Hash             : b1b2c3d4e5f60718293a4b5c6d7e8f9012345678
            Certificate Store Name       : My
            """;
        var warnings = new List<string>();

        var mappings = HttpSysService.ParseText(text, warnings);

        Assert.Equal(2, mappings.Count);
        Assert.Contains(mappings, m => m.Port == 443 && m.HostName == "portal.example.com");
        Assert.Contains(mappings, m => m.Port == 443 && m.Kind == Models.HttpSysMappingKind.IpPort);
        Assert.Empty(warnings);
    }

    [Theory]
    [InlineData("netsh-ssl-en.txt", 4)]
    [InlineData("netsh-ssl-de.txt", 2)]
    [InlineData("netsh-ssl-fr.txt", 2)]
    [InlineData("netsh-ssl-zh.txt", 3)]
    public void RealNetshFixturesParseWithoutWarnings(string file, int expectedCount)
    {
        var (mappings, warnings) = ParseFixture(file);

        Assert.Equal(expectedCount, mappings.Count);
        Assert.Empty(warnings);
    }

    [Fact]
    public void EnglishFixtureKeepsIpHostNameIpv6AndCcsApart()
    {
        var (mappings, _) = ParseFixture("netsh-ssl-en.txt");

        var ip = Assert.Single(mappings, m => m.Key == "0.0.0.0:443");
        Assert.Equal(HttpSysMappingKind.IpPort, ip.Kind);
        Assert.Equal("a1b2c3d4e5f60718293a4b5c6d7e8f9012345678", ip.CertificateThumbprint);
        Assert.Equal("My", ip.StoreName);

        var host = Assert.Single(mappings, m => m.Key == "portal.example.com:443");
        Assert.Equal(HttpSysMappingKind.HostnamePort, host.Kind);
        Assert.Equal("WebHosting", host.StoreName);

        var ipv6 = Assert.Single(mappings, m => m.Key == "[::]:443");
        Assert.Equal(HttpSysMappingKind.IpPort, ipv6.Kind);

        var ccs = Assert.Single(mappings, m => m.Key == "ccs:8443");
        Assert.Equal(HttpSysMappingKind.CentralCertificateStore, ccs.Kind);
        Assert.Equal(8443, ccs.Port);
        Assert.Equal("", ccs.CertificateThumbprint);
    }

    [Theory]
    [InlineData("netsh-ssl-de.txt", "portal.example.com:443", "WebHosting")]
    [InlineData("netsh-ssl-fr.txt", "boutique.example.com:443", "WebHosting")]
    [InlineData("netsh-ssl-zh.txt", "shop.example.com:443", "WebHosting")]
    public void LocalizedLabelsDoNotChangeTheParsedBinding(string file, string hostKey, string store)
    {
        var (mappings, _) = ParseFixture(file);

        var host = Assert.Single(mappings, m => m.Key == hostKey);
        Assert.Equal(HttpSysMappingKind.HostnamePort, host.Kind);
        Assert.Equal(store, host.StoreName);
        Assert.Equal(443, host.Port);

        var ip = Assert.Single(mappings, m => m.Key == "0.0.0.0:443");
        Assert.Equal(HttpSysMappingKind.IpPort, ip.Kind);
        Assert.Equal("My", ip.StoreName);
    }

    [Fact]
    public void LocalizedCcsPortIsRecognizedFromItsBlockShape()
    {
        var (mappings, warnings) = ParseFixture("netsh-ssl-zh.txt");

        var ccs = Assert.Single(mappings, m => m.Key == "ccs:8443");
        Assert.Equal(HttpSysMappingKind.CentralCertificateStore, ccs.Kind);
        Assert.Empty(warnings);
    }

    [Fact]
    public void MalformedBlocksWarnAndKeepTheValidEntry()
    {
        var (mappings, warnings) = ParseFixture("netsh-ssl-malformed.txt");

        var valid = Assert.Single(mappings);
        Assert.Equal("portal.example.com:443", valid.Key);
        Assert.True(warnings.Count >= 3, $"Expected malformed-block warnings, got {warnings.Count}: {string.Join(" | ", warnings)}");
        Assert.Contains(warnings, w => w.Contains("no recognizable endpoint", StringComparison.Ordinal));
    }

    private static (IReadOnlyList<HttpSysSslMapping> Mappings, List<string> Warnings) ParseFixture(string fileName)
    {
        var path = Path.Combine(AppContext.BaseDirectory, "Fixtures", "HttpSys", fileName);
        var text = File.ReadAllText(path);
        var warnings = new List<string>();
        var mappings = HttpSysService.ParseText(text, warnings);
        return (mappings, warnings);
    }
}
