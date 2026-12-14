using MicronIISSSLManager.Services;
using Xunit;

namespace MicronIISSSLManager.Tests;

public sealed class ReadinessCheckServiceTests
{
    [Fact]
    public void MissingAcmeExecutableAndHandoffFolderAreReportedExplicitly()
    {
        var root = Path.Combine(Path.GetTempPath(), $"micron-readiness-tests-{Guid.NewGuid():N}");
        var settings = new AppSettings
        {
            AcmeClientPath = Path.Combine(root, "missing.exe"),
            BackupFolder = Path.Combine(root, "backups"),
            HandoffFolder = Path.Combine(root, "handoff")
        };

        var report = new ReadinessCheckService().Run(settings);

        var client = Assert.Single(report.Checks, check => check.Name == "External ACME client");
        Assert.Equal("Failed", client.Status);
        Assert.Contains("not found", client.Detail, StringComparison.OrdinalIgnoreCase);

        var handoff = Assert.Single(report.Checks, check => check.Name == "Renewal handoff folder");
        Assert.Equal("Warning", handoff.Status);
        Assert.Contains("does not exist", handoff.Detail, StringComparison.OrdinalIgnoreCase);
    }
}
