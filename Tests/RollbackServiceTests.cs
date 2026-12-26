using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;
using Xunit;

namespace MicronIISSSLManager.Tests;

/// <summary>
/// Restore must cover both sides of a binding change: the IIS binding and the HTTP.sys mapping.
/// These checks do not touch IIS; the real writes run only in the lab.
/// </summary>
public sealed class RollbackServiceTests
{
    [Fact]
    public void RestoringARemovedBindingAlsoChecksTheHttpSysMapping()
    {
        var record = new BindingBackupRecord
        {
            Action = BindingBackupActions.RemoveBinding,
            SiteName = "MicronRollbackTest-" + Guid.NewGuid().ToString("N")[..8],
            SiteId = long.MaxValue,
            Protocol = "https",
            BindingInformation = "*:9:"
        };

        var report = new RollbackService().Restore(record);

        Assert.Equal(2, report.Steps.Count);
        Assert.Contains(report.Steps, step => step.Target == "HTTP.sys mapping");
    }

    [Fact]
    public void RestoringAnAddedBindingAlsoChecksTheHttpSysMapping()
    {
        var record = new BindingBackupRecord
        {
            Action = BindingBackupActions.CreateBinding,
            SiteName = "MicronRollbackTest-" + Guid.NewGuid().ToString("N")[..8],
            SiteId = long.MaxValue,
            Protocol = "https",
            BindingInformation = "*:9:"
        };

        var report = new RollbackService().Restore(record);

        Assert.Equal(2, report.Steps.Count);
        Assert.Contains(report.Steps, step => step.Target == "HTTP.sys mapping");
    }

    [Fact]
    public void AnOlderRecordWithoutStateReportsASingleClearStep()
    {
        var report = new RollbackService().Restore(new BindingBackupRecord
        {
            Action = "",
            SiteName = "Portal",
            BindingInformation = "*:443:"
        });

        var step = Assert.Single(report.Steps);
        Assert.Equal("Skipped", step.Status);
        Assert.Contains("nothing to restore", step.Detail, StringComparison.OrdinalIgnoreCase);
    }
}
