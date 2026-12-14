using MicronIISSSLManager.Services;
using Xunit;

namespace MicronIISSSLManager.Tests;

public sealed class IisBindingParsingTests
{
    [Theory]
    [InlineData("*:443:portal.example.com", "*", 443, "portal.example.com")]
    [InlineData("10.0.0.5:8443:", "10.0.0.5", 8443, "")]
    [InlineData("[::]:443:site.example.com", "[::]", 443, "site.example.com")]
    [InlineData("*:443", "*", 443, "")]
    public void ParseBindingInformationSplitsFromTheRight(
        string input, string ip, int port, string host)
    {
        var (actualIp, actualPort, actualHost) = IisService.ParseBindingInformation(input);

        Assert.Equal(ip, actualIp);
        Assert.Equal(port, actualPort);
        Assert.Equal(host, actualHost);
    }

    [Fact]
    public void EmptyBindingInformationFallsBackToPort443()
    {
        var (ip, port, host) = IisService.ParseBindingInformation("  ");

        Assert.Equal("", ip);
        Assert.Equal(443, port);
        Assert.Equal("", host);
    }
}
