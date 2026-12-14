using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;
using Xunit;

namespace MicronIISSSLManager.Tests;

public sealed class FindingSuppressionServiceTests : IDisposable
{
    private readonly string _folder = Path.Combine(
        Path.GetTempPath(), "micron-suppress-" + Guid.NewGuid().ToString("N"));

    private string FilePath => Path.Combine(_folder, "finding-suppressions.json");

    public FindingSuppressionServiceTests() => Directory.CreateDirectory(_folder);

    public void Dispose()
    {
        try
        {
            Directory.Delete(_folder, recursive: true);
        }
        catch (IOException)
        {
            // A locked temp file should not fail the test.
        }
    }

    private static HealthFinding Finding(string target = "Shop (*:443:shop.example.com)") => new()
    {
        Severity = "Warning",
        Category = "Missing certificate",
        Target = target,
        Message = "The certificate is missing from the store."
    };

    [Fact]
    public void AddAndLoadKeepTheReasonAndReviewDate()
    {
        var service = new FindingSuppressionService(FilePath);
        var review = new DateTime(2027, 3, 1, 23, 59, 59, DateTimeKind.Utc);

        var (ok, error) = service.Add(Finding(), "Legacy client contract ends in March.", review, "LAB\\tester");
        Assert.True(ok, error);

        var (list, loadError) = service.Load();

        Assert.Equal("", loadError);
        var entry = Assert.Single(list);
        Assert.Equal("Missing certificate", entry.Category);
        Assert.Equal("Legacy client contract ends in March.", entry.Reason);
        Assert.Equal(review, entry.ReviewUtc);
        Assert.Equal("LAB\\tester", entry.CreatedBy);
    }

    [Fact]
    public void SameFindingReplacesTheEarlierAcceptance()
    {
        var service = new FindingSuppressionService(FilePath);
        var first = new DateTime(2027, 1, 1, 0, 0, 0, DateTimeKind.Utc);
        var second = new DateTime(2027, 6, 1, 0, 0, 0, DateTimeKind.Utc);

        Assert.True(service.Add(Finding(), "First reason.", first, "a").Ok);
        Assert.True(service.Add(Finding(), "Second reason.", second, "b").Ok);

        var (list, _) = service.Load();

        var entry = Assert.Single(list);
        Assert.Equal("Second reason.", entry.Reason);
        Assert.Equal(second, entry.ReviewUtc);
    }

    [Fact]
    public void CategoryAndTargetMatchWithoutCaseOrExtraSpaces()
    {
        var service = new FindingSuppressionService(FilePath);
        Assert.True(service.Add(Finding(), "Accepted for now.", DateTime.UtcNow.AddDays(30), "a").Ok);

        var (list, _) = service.Load();
        var other = new HealthFinding
        {
            Category = "  missing certificate ",
            Target = " Shop (*:443:shop.example.com)  "
        };

        FindingSuppressionService.Annotate([other], list, DateTime.UtcNow);

        Assert.True(other.SuppressionActive);
        Assert.Contains("Review by", other.SuppressionText, StringComparison.Ordinal);
        Assert.Contains("Accepted for now.", other.SuppressionText, StringComparison.Ordinal);
    }

    [Fact]
    public void ExpiredReviewDateReturnsTheFindingToTheQueue()
    {
        var service = new FindingSuppressionService(FilePath);
        Assert.True(service.Add(Finding(), "Old acceptance.", DateTime.UtcNow.AddDays(-1), "a").Ok);

        var (list, _) = service.Load();
        var finding = Finding();
        FindingSuppressionService.Annotate([finding], list, DateTime.UtcNow);

        Assert.False(finding.SuppressionActive);
        Assert.Contains("expired", finding.SuppressionText, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void RemoveDeletesOnlyTheMatchingFinding()
    {
        var service = new FindingSuppressionService(FilePath);
        Assert.True(service.Add(Finding("A"), "One.", DateTime.UtcNow.AddDays(10), "a").Ok);
        Assert.True(service.Add(Finding("B"), "Two.", DateTime.UtcNow.AddDays(10), "a").Ok);

        var (ok, error) = service.Remove(Finding("A"));
        Assert.True(ok, error);

        var (list, _) = service.Load();
        var entry = Assert.Single(list);
        Assert.Equal("B", entry.Target);
    }

    [Fact]
    public void MissingFileIsNoSuppressionAndNoError()
    {
        var (list, error) = new FindingSuppressionService(FilePath).Load();

        Assert.Empty(list);
        Assert.Equal("", error);
    }

    [Fact]
    public void MalformedFileIsReportedAndHidesNothing()
    {
        File.WriteAllText(FilePath, "{ broken");

        var (list, error) = new FindingSuppressionService(FilePath).Load();

        Assert.Empty(list);
        Assert.Contains("Could not read", error, StringComparison.Ordinal);
    }
}
