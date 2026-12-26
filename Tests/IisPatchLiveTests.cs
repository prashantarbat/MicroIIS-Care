using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;
using Xunit;

namespace MicronIISSSLManager.Tests;

public sealed class IisPatchLiveTests
{
    private sealed class FakeFeedClient : IPatchFeedClient
    {
        private readonly IisPatchFeed? _feed;

        public FakeFeedClient(IisPatchFeed? feed = null)
        {
            _feed = feed;
        }

        public Task<IisPatchFeed> FetchAsync(CancellationToken ct) =>
            _feed is null
                ? Task.FromException<IisPatchFeed>(new HttpRequestException("offline"))
                : Task.FromResult(_feed);
    }

    private static string TempCachePath() =>
        Path.Combine(Path.GetTempPath(), "micron-iis-patch-tests", Guid.NewGuid().ToString("N") + ".json");

    private static void DeleteCache(string path)
    {
        if (File.Exists(path)) File.Delete(path);
        var folder = Path.GetDirectoryName(path);
        if (folder is not null && Directory.Exists(folder) && !Directory.EnumerateFileSystemEntries(folder).Any())
            Directory.Delete(folder);
    }

    private static IisPatchFeedItem OsItem(string cve, params IisPatchFeedProduct[] products) => new()
    {
        Cve = cve,
        Title = "Windows IIS Tampering Vulnerability",
        Description = "A problem in IIS.",
        Impact = "Tampering",
        Severity = "Important",
        Tag = "Windows IIS",
        ReleaseDate = new DateTimeOffset(2026, 12, 8, 0, 0, 0, TimeSpan.Zero),
        Products = products
    };

    private static IisPatchFeedItem DotNetItem(string cve, params IisPatchFeedProduct[] products) => new()
    {
        Cve = cve,
        Title = ".NET Framework Remote Code Execution Vulnerability",
        Description = "A problem in ASP.NET.",
        Impact = "Remote Code Execution",
        Severity = "Critical",
        Tag = ".NET Framework",
        IsDotNet = true,
        ReleaseDate = new DateTimeOffset(2026, 12, 8, 0, 0, 0, TimeSpan.Zero),
        Products = products
    };

    private static IisPatchFeedProduct Product(string name, string platform, params IisPatchFixedBuild[] fixes) =>
        new() { Product = name, Platform = platform, Fixes = fixes };

    private static IisPatchFixedBuild Fix(string version, string kb, bool hotpatch = false) =>
        new() { Version = version, Kb = kb, Hotpatch = hotpatch };

    private static IisPatchEnvironment Env(
        int build,
        int ubr,
        string installationType = "Client",
        string displayVersion = "25H2",
        Version[]? systemWeb = null,
        params string[] kbs) =>
        new()
        {
            ProductName = "Test Windows",
            DisplayVersion = displayVersion,
            InstallationType = installationType,
            Build = build,
            Ubr = ubr,
            IisInstalled = true,
            SystemWebVersions = systemWeb ?? new[] { new Version(4, 8, 9366, 0) },
            InstalledKbNumbers = kbs
        };

    [Fact]
    public void VulnerabilityParserKeepsRecentIisAndAspNetItemsOnly()
    {
        const string json = """
            {"value":[
              {"cveNumber":"CVE-2026-900001","cveTitle":"Windows IIS Tampering Vulnerability","releaseDate":"2026-12-08T08:00:00-08:00","tag":"Windows IIS","description":"<p>Improper <b>authorization</b> &amp; more.</p>","impact":"Tampering","severity":"Important","baseScore":7.8,"vectorString":"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N","exploited":"No","latestSoftwareRelease":"Exploitation Unlikely"},
              {"cveNumber":"CVE-2026-900002","cveTitle":".NET Framework Remote Code Execution Vulnerability","releaseDate":"2026-12-08T08:00:00-08:00","tag":".NET Framework","description":"<p>Code injection in .NET Framework.</p>","impact":"Remote Code Execution","severity":"Critical","cvssSets":[{"baseScore":9.8,"vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],"exploited":"Yes","latestSoftwareRelease":"Exploitation More Likely","articles":[{"description":"<p>An attacker could send a request to an ASP.NET application.</p>"}]},
              {"cveNumber":"CVE-2026-900003","cveTitle":".NET Framework Denial of Service Vulnerability","releaseDate":"2026-12-08T08:00:00-08:00","tag":".NET Framework","description":"<p>Only desktop apps.</p>","impact":"Denial of Service","severity":"Important"},
              {"cveNumber":"CVE-2025-000001","cveTitle":"Windows IIS Tampering Vulnerability","releaseDate":"2025-01-01T08:00:00-08:00","tag":"Windows IIS","description":"<p>Old.</p>"},
              {"cveNumber":"CVE-2026-900004","cveTitle":"Windows Kernel Elevation of Privilege Vulnerability","releaseDate":"2026-12-08T08:00:00-08:00","tag":"Windows Kernel","description":"<p>Not IIS.</p>"}
            ]}
            """;

        var items = MsrcPatchFeedClient.ParseVulnerabilities(json, new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero));

        Assert.Equal(2, items.Count);
        Assert.Equal("CVE-2026-900001", items[0].Cve);
        Assert.Equal("7.8", items[0].CvssScore);
        Assert.Equal("Improper authorization & more.", items[0].Description);
        Assert.False(items[0].IsDotNet);
        Assert.Equal("CVE-2026-900002", items[1].Cve);
        Assert.Equal("9.8", items[1].CvssScore);
        Assert.Contains("CVSS:3.1/", items[1].CvssVector, StringComparison.Ordinal);
        Assert.True(items[1].IsDotNet);
        Assert.True(items[1].Exploited);
    }

    [Fact]
    public void AffectedProductParserReadsKbsHotpatchAndDotNetVersions()
    {
        const string json = """
            {"value":[
              {"cveNumber":"CVE-2026-900001","product":"Windows 11 Version 25H2 for x64-based Systems","platform":"","kbArticles":[
                {"articleName":"5143579","fixedBuildNumber":"10.0.26200.10251","downloadName":"Security Update"},
                {"articleName":"KB5143587","fixedBuildNumber":"10.0.26200.10185","downloadName":"Security Hotpatch Update"}]},
              {"cveNumber":"CVE-2026-900002","product":"Microsoft .NET Framework 3.5 AND 4.8.1","platform":"Windows 11 version 25H2","kbArticles":[
                {"articleName":"5137282","fixedBuildNumber":"2.0.50727.9192 AND\n4.8.9366.0","downloadName":"Security Update"}]},
              {"cveNumber":"CVE-2026-900001","product":"Windows 11 Version 25H2 for ARM64-based Systems","platform":"","kbArticles":[
                {"articleName":"5143579","fixedBuildNumber":"not-a-version","downloadName":"Security Update"}]}
            ]}
            """;
        var dotNetCves = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { "CVE-2026-900002" };

        var products = MsrcPatchFeedClient.ParseAffectedProducts(json, dotNetCves);

        var os = Assert.Single(products["CVE-2026-900001"]);
        Assert.Equal(2, os.Fixes.Count);
        Assert.Equal("KB5143579", os.Fixes[0].Kb);
        Assert.Equal("10.0.26200.10251", os.Fixes[0].Version);
        Assert.False(os.Fixes[0].Hotpatch);
        Assert.Equal("KB5143587", os.Fixes[1].Kb);
        Assert.True(os.Fixes[1].Hotpatch);

        var net = Assert.Single(products["CVE-2026-900002"]);
        Assert.Equal(new[] { "2.0.50727.9192", "4.8.9366.0" }, net.Fixes.Select(fix => fix.Version));
        Assert.All(net.Fixes, fix => Assert.Equal("KB5137282", fix.Kb));
    }

    [Fact]
    public async Task LiveListFlagsOldBuildAndSavedCopyWorksOffline()
    {
        var cache = TempCachePath();
        try
        {
            var feed = new IisPatchFeed
            {
                FetchedAt = new DateTimeOffset(2026, 12, 25, 10, 30, 0, TimeSpan.Zero),
                Items = new[]
                {
                    OsItem("CVE-2026-900001",
                        Product("Windows 11 Version 25H2 for x64-based Systems", "",
                            Fix("10.0.26200.10251", "KB5143579"))),
                    DotNetItem("CVE-2026-900002",
                        Product("Microsoft .NET Framework 4.8.1", "Windows 11 version 25H2",
                            Fix("4.8.9366.0", "KB5137282")))
                }
            };

            var online = new IisPatchService(new FakeFeedClient(feed), cache);
            Assert.True(await online.RefreshOnlineAsync());

            var oldResult = online.Check(Env(26200, 10248));
            Assert.Equal(IisPatchState.MissingPatch,
                oldResult.Items.Single(item => item.Cve == "CVE-2026-900001").State);
            Assert.Equal(IisPatchState.Patched,
                oldResult.Items.Single(item => item.Cve == "CVE-2026-900002").State);
            Assert.Equal(1, oldResult.MissingCount);
            Assert.Contains("Microsoft's Security Update Guide", oldResult.SourceText);
            Assert.Contains("checked", oldResult.SourceText, StringComparison.OrdinalIgnoreCase);

            var newResult = online.Check(Env(26200, 10251));
            Assert.Equal(0, newResult.MissingCount);

            var offline = new IisPatchService(new FakeFeedClient(), cache);
            Assert.False(await offline.RefreshOnlineAsync());
            var savedResult = offline.Check(Env(26200, 10248));
            Assert.Equal(1, savedResult.MissingCount);
            Assert.Contains("saved copy", savedResult.SourceText, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("25 December 2026", savedResult.SourceText);
        }
        finally
        {
            DeleteCache(cache);
        }
    }

    [Fact]
    public async Task OfflineWithoutSavedCopyFallsBackToBuiltInList()
    {
        var cache = TempCachePath();
        try
        {
            var service = new IisPatchService(new FakeFeedClient(), cache);

            Assert.False(await service.RefreshOnlineAsync());

            var result = service.Check(Env(26200, 10251));
            Assert.Equal(3, result.Items.Count);
            Assert.Contains("built-in", result.SourceText, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            DeleteCache(cache);
        }
    }

    [Fact]
    public async Task LiveListMatchesServerEditionAndInstalledHotpatchKb()
    {
        var cache = TempCachePath();
        try
        {
            var feed = new IisPatchFeed
            {
                FetchedAt = new DateTimeOffset(2026, 12, 25, 10, 30, 0, TimeSpan.Zero),
                Items = new[]
                {
                    OsItem("CVE-2026-900001",
                        Product("Windows 11 Version 24H2 for x64-based Systems", "",
                            Fix("10.0.26100.10251", "KB5143579")),
                        Product("Windows Server 2025", "",
                            Fix("10.0.26100.34034", "KB5143580"),
                            Fix("10.0.26100.33917", "KB5134633", hotpatch: true)))
                }
            };
            var service = new IisPatchService(new FakeFeedClient(feed), cache);
            Assert.True(await service.RefreshOnlineAsync());

            Assert.Equal(IisPatchState.Patched,
                service.Check(Env(26100, 10251, displayVersion: "24H2")).Items[0].State);

            var serverOld = service.Check(Env(26100, 10251, installationType: "Server", displayVersion: "25H2"));
            Assert.Equal(IisPatchState.MissingPatch, serverOld.Items[0].State);
            Assert.Contains("KB5143580", serverOld.Items[0].FixText);

            Assert.Equal(IisPatchState.Patched,
                service.Check(Env(26100, 34034, installationType: "Server", displayVersion: "25H2")).Items[0].State);
            Assert.Equal(IisPatchState.Patched,
                service.Check(Env(26100, 33917, installationType: "Server", displayVersion: "25H2", kbs: "KB5134633")).Items[0].State);
        }
        finally
        {
            DeleteCache(cache);
        }
    }

    [Fact]
    public async Task LiveListChecksEachDotNetLineAgainstItsOwnFix()
    {
        var cache = TempCachePath();
        try
        {
            var feed = new IisPatchFeed
            {
                FetchedAt = new DateTimeOffset(2026, 12, 25, 10, 30, 0, TimeSpan.Zero),
                Items = new[]
                {
                    DotNetItem("CVE-2026-900002",
                        Product("Microsoft .NET Framework 4.8 AND 4.8.1", "Windows 11 version 25H2",
                            Fix("4.8.4813.0", "KB5137282"),
                            Fix("4.8.9366.0", "KB5137283")))
                }
            };
            var service = new IisPatchService(new FakeFeedClient(feed), cache);
            Assert.True(await service.RefreshOnlineAsync());

            var line48 = service.Check(Env(26200, 10251, systemWeb: new[] { new Version(4, 8, 4813, 0) }));
            Assert.Equal(IisPatchState.Patched, line48.Items[0].State);

            var old48 = service.Check(Env(26200, 10251, systemWeb: new[] { new Version(4, 8, 4500, 0) })).Items[0];
            Assert.Equal(IisPatchState.MissingPatch, old48.State);
            Assert.Contains("4.8.4813.0", old48.Detail);
            Assert.Contains("KB5137282", old48.FixText);

            var old481 = service.Check(Env(26200, 10251, systemWeb: new[] { new Version(4, 8, 9000, 0) })).Items[0];
            Assert.Equal(IisPatchState.MissingPatch, old481.State);
            Assert.Contains("4.8.9366.0", old481.Detail);
        }
        finally
        {
            DeleteCache(cache);
        }
    }
}
