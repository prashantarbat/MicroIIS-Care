using MicronIISSSLManager.Services;
using Xunit;

namespace MicronIISSSLManager.Tests;

/// <summary>
/// The address checks of <see cref="SiteBindingService"/> do not touch IIS, so they run on every
/// machine. The IIS writes themselves are covered by the lab tests.
/// </summary>
public sealed class SiteBindingServiceTests
{
    [Theory]
    [InlineData("*", 443, "", "*:443:")]
    [InlineData("", 80, "", "*:80:")]
    [InlineData("192.0.2.10", 8080, " Portal.Example.COM ", "192.0.2.10:8080:portal.example.com")]
    [InlineData("[::]", 443, "portal.example.com", "[::]:443:portal.example.com")]
    public void BindingInformationIsBuiltFromTheParts(string ip, int port, string host, string expected) =>
        Assert.Equal(expected, SiteBindingService.BuildBindingInformation(ip, port, host));

    [Theory]
    [InlineData("ftp", "*", 443, "", "HTTP")]
    [InlineData("http", "*", 0, "", "port")]
    [InlineData("https", "*", 70000, "portal.example.com", "port")]
    [InlineData("https", "2001:db8::1", 443, "", "brackets")]
    [InlineData("https", "*", 443, "portal example.com", "host name")]
    [InlineData("https", "*", 443, "portal:443", "host name")]
    public void InvalidInputIsRejected(string protocol, string ip, int port, string host, string expected)
    {
        var error = SiteBindingService.ValidateTarget(protocol, ip, port, host);

        Assert.NotEqual("", error);
        Assert.Contains(expected, error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void ValidTargetIsAccepted() =>
        Assert.Equal("", SiteBindingService.ValidateTarget("HTTPS", "*", 443, "Portal.Example.com"));
}
