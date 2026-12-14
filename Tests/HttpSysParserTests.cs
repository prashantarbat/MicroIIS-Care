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
}
