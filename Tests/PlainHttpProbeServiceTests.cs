using MicronIISSSLManager.Services;
using Xunit;

namespace MicronIISSSLManager.Tests;

public sealed class PlainHttpProbeServiceTests
{
    [Theory]
    [InlineData(301, "https://portal.example.com/", "Redirects to HTTPS")]
    [InlineData(308, "https://portal.example.com/", "Redirects to HTTPS")]
    [InlineData(302, "http://portal.example.com/home", "Redirects to plain HTTP")]
    [InlineData(200, "", "Serves plain HTTP")]
    [InlineData(403, "", "Serves plain HTTP (sign-in required)")]
    [InlineData(404, "", "Answers 404")]
    [InlineData(503, "", "Answers 503")]
    public void ClassifyNamesWhatTheEndpointDoes(int status, string location, string expected)
    {
        var result = PlainHttpProbeService.Classify(status, location);

        Assert.StartsWith(expected, result);
    }

    [Fact]
    public void RedirectToAnotherHostIsNotTreatedAsSafe()
    {
        var result = PlainHttpProbeService.Classify(301, "https://other.example.com/", "portal.example.com");

        Assert.Equal("Redirects to another host (301)", result);
    }

    [Fact]
    public void RedirectOnTheSameHostIsTreatedAsSafe()
    {
        var result = PlainHttpProbeService.Classify(301, "https://portal.example.com/", "portal.example.com");

        Assert.Equal("Redirects to HTTPS (301)", result);
    }
}
