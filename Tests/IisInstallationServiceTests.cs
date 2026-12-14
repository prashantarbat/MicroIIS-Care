using MicronIISSSLManager.Services;
using Xunit;

namespace MicronIISSSLManager.Tests;

public sealed class IisInstallationServiceTests
{
    [Theory]
    [InlineData(true, true, IisInstallationStatus.Installed)]
    [InlineData(false, false, IisInstallationStatus.NotInstalled)]
    [InlineData(true, false, IisInstallationStatus.Unknown)]
    [InlineData(false, true, IisInstallationStatus.Unknown)]
    public void ClassifiesIisInstallationUsingRegistryAndConfigEvidence(
        bool setupKeyExists,
        bool configExists,
        IisInstallationStatus expected)
    {
        Assert.Equal(expected, IisInstallationService.Classify(setupKeyExists, configExists));
    }
}
