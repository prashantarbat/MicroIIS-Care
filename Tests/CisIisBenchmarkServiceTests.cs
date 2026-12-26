using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;
using Xunit;

namespace MicronIISSSLManager.Tests;

/// <summary>
/// The checklist definitions and the empty-selection guard need no IIS. The real IIS read and write
/// are not covered here; the machine-wide controls are not safe to change in a unit test.
/// </summary>
public sealed class CisIisBenchmarkServiceTests
{
    [Fact]
    public void ChecklistHasUniqueIdsAndOnlyIisRowsCanBeApplied()
    {
        var items = new CisIisBenchmarkService().Inspect();

        Assert.Equal(items.Count, items.Select(item => item.Id).Distinct(StringComparer.Ordinal).Count());
        Assert.All(items, item =>
        {
            Assert.False(string.IsNullOrWhiteSpace(item.Control));
            Assert.False(string.IsNullOrWhiteSpace(item.Target));
            Assert.Contains(item.Level, new[] { "L1", "L2" });
            Assert.False(item.Selected);
        });

        Assert.Contains(items, item => item.Id == "1.3");
        Assert.Contains(items, item => item.Id == "4.6");
        Assert.Contains(items, item => item.Id == "4.10");
        Assert.Contains(items, item => item.Kind == CisBenchmarkKind.HandledElsewhere);
        Assert.Contains(items, item => item.Kind == CisBenchmarkKind.Manual);
        Assert.All(items.Where(item => item.Kind != CisBenchmarkKind.IisConfiguration),
            item => Assert.False(item.CanApply));
    }

    [Fact]
    public void RowsThatIisCouldNotReadCannotBeApplied()
    {
        var item = new CisBenchmarkItem
        {
            Kind = CisBenchmarkKind.IisConfiguration,
            Status = CisIisBenchmarkService.Unreadable
        };

        Assert.False(item.CanApply);
    }

    [Fact]
    public void MismatchedIisControlsBecomeOneWarningFindingForTheChecklist()
    {
        var finding = CisIisBenchmarkService.Audit(
        [
            new CisBenchmarkItem
            {
                Id = "1.3", Control = "Directory browsing is disabled",
                Kind = CisBenchmarkKind.IisConfiguration, Status = CisIisBenchmarkService.NotCompliant
            },
            new CisBenchmarkItem
            {
                Id = "3.12", Control = "Server header is removed",
                Kind = CisBenchmarkKind.IisConfiguration, Status = CisIisBenchmarkService.NotCompliant
            },
            new CisBenchmarkItem
            {
                Id = "7.1", Control = "HSTS is enabled",
                Kind = CisBenchmarkKind.HandledElsewhere, Status = CisIisBenchmarkService.NotCompliant
            }
        ]);

        var item = Assert.IsType<HealthFinding>(finding);
        Assert.Equal("Warning", item.Severity);
        Assert.Equal("CIS IIS 10 baseline", item.Category);
        Assert.Equal(FindingActionKind.OpenCisChecklist, item.ActionKind);
        Assert.Contains("2 CIS", item.Message, StringComparison.Ordinal);
        Assert.Contains("1.3", item.Message, StringComparison.Ordinal);
        Assert.Contains("3.12", item.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("7.1", item.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void ChecklistWithNoMismatchOrNoReadableValueGivesNoFinding()
    {
        Assert.Null(CisIisBenchmarkService.Audit(
        [
            new CisBenchmarkItem
            {
                Id = "1.3", Control = "Directory browsing is disabled",
                Kind = CisBenchmarkKind.IisConfiguration, Status = CisIisBenchmarkService.Compliant
            }
        ]));

        Assert.Null(CisIisBenchmarkService.Audit(
        [
            new CisBenchmarkItem
            {
                Id = "3.12", Control = "Server header is removed",
                Kind = CisBenchmarkKind.IisConfiguration, Status = CisIisBenchmarkService.Unreadable
            }
        ]));
    }

    [Fact]
    public void ApplyWithNothingSelectedSaysSoAndWritesNoBackup()
    {
        var root = Path.Combine(Path.GetTempPath(), "micron-cis-" + Guid.NewGuid().ToString("N"));
        try
        {
            var result = new CisIisBenchmarkService().Apply(
                [new CisBenchmarkItem { Id = "1.3", Kind = CisBenchmarkKind.IisConfiguration, Status = CisIisBenchmarkService.NotCompliant }],
                root);

            Assert.False(result.Ok);
            Assert.Contains("Select at least one", result.Error, StringComparison.Ordinal);
            Assert.False(Directory.Exists(root));
        }
        finally
        {
            if (Directory.Exists(root))
                Directory.Delete(root, recursive: true);
        }
    }
}
