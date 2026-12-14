using MicronIISSSLManager.Services;
using Xunit;

namespace MicronIISSSLManager.Tests;

public sealed class SiteMigrationPathPlannerTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"micron-site-migration-tests-{Guid.NewGuid():N}");

    [Fact]
    public void PlanPreservesInRootRelativePathsAndMapsExternalApplicationsSeparately()
    {
        var sourceRoot = Path.Combine(_root, "old-site");
        var apiRoot = Path.Combine(sourceRoot, "api");
        var sharedRoot = Path.Combine(_root, "shared");
        var destination = Path.Combine(_root, "new-site");
        Directory.CreateDirectory(apiRoot);
        Directory.CreateDirectory(sharedRoot);
        Directory.CreateDirectory(destination);

        var plan = SiteMigrationPathPlanner.CreatePlan(
            4,
            "Example",
            [
                new SiteVirtualDirectory("/", "/", sourceRoot),
                new SiteVirtualDirectory("/api", "/", apiRoot),
                new SiteVirtualDirectory("/assets", "/", sharedRoot),
                new SiteVirtualDirectory("/cdn", "/", sharedRoot)
            ],
            destination);

        Assert.Equal(destination, plan.Entries[0].DestinationPath);
        Assert.Equal(Path.Combine(destination, "api"), plan.Entries[1].DestinationPath);
        Assert.Equal(plan.Entries[2].DestinationPath, plan.Entries[3].DestinationPath);
        Assert.StartsWith(Path.Combine(destination, "_iis-external"), plan.Entries[2].DestinationPath);
        Assert.Single(plan.CopyRoots, pair => pair.SourcePath == sourceRoot);
        Assert.DoesNotContain(plan.CopyRoots, pair => pair.SourcePath == apiRoot);
    }

    [Fact]
    public void PlanRejectsDestinationInsideAnIisSourcePath()
    {
        var sourceRoot = Path.Combine(_root, "site");
        Directory.CreateDirectory(sourceRoot);

        var error = Assert.Throws<InvalidOperationException>(() =>
            SiteMigrationPathPlanner.CreatePlan(
                1,
                "Example",
                [new SiteVirtualDirectory("/", "/", sourceRoot)],
                Path.Combine(sourceRoot, "moved")));

        Assert.Contains("overlaps", error.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void PlanRequiresAnEmptyDestination()
    {
        var sourceRoot = Path.Combine(_root, "site");
        var destination = Path.Combine(_root, "destination");
        Directory.CreateDirectory(sourceRoot);
        Directory.CreateDirectory(destination);
        File.WriteAllText(Path.Combine(destination, "keep.txt"), "not empty");

        var error = Assert.Throws<IOException>(() =>
            SiteMigrationPathPlanner.CreatePlan(
                1,
                "Example",
                [new SiteVirtualDirectory("/", "/", sourceRoot)],
                destination));

        Assert.Contains("must be empty", error.Message, StringComparison.OrdinalIgnoreCase);
    }

    public void Dispose()
    {
        if (Directory.Exists(_root))
            Directory.Delete(_root, recursive: true);
    }
}
