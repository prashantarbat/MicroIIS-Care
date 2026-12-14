using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;
using Xunit;

namespace MicronIISSSLManager.Tests;

public sealed class BaselineServiceTests : IDisposable
{
    private readonly string _folder = Path.Combine(
        Path.GetTempPath(), "micron-baseline-" + Guid.NewGuid().ToString("N"));

    private string FilePath => Path.Combine(_folder, "baseline.json");

    public BaselineServiceTests() => Directory.CreateDirectory(_folder);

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

    private static BindingRecord Https(
        string site = "Portal",
        string binding = "*:443:portal.example.com",
        int flags = 1,
        string thumbprint = "AAA111") => new()
    {
        SiteName = site,
        Protocol = "https",
        BindingInformation = binding,
        SslFlags = flags,
        CertificateThumbprint = thumbprint,
        CertificateStore = "My"
    };

    private static PlainHttpBinding Http(string site = "Portal", string binding = "*:80:portal.example.com") => new()
    {
        SiteName = site,
        BindingInformation = binding,
        Port = 80,
        HostName = "portal.example.com"
    };

    private static HttpSysSslMapping Mapping(
        string key = "portal.example.com:443",
        string thumbprint = "AAA111") => new()
    {
        Key = key,
        Kind = HttpSysMappingKind.HostnamePort,
        CertificateThumbprint = thumbprint,
        StoreName = "My"
    };

    private static CcsState Ccs() => new()
    {
        Availability = CcsAvailability.Disabled,
        StorePath = @"C:\certs",
        IdentityName = "",
        HasSharePassword = false,
        HasPrivateKeyPassword = false
    };

    private BaselineSnapshot Capture(
        IReadOnlyList<BindingRecord>? bindings = null,
        IReadOnlyList<PlainHttpBinding>? http = null,
        IReadOnlyList<HttpSysSslMapping>? mappings = null,
        CcsState? ccs = null) =>
        new BaselineService(FilePath).Capture(
            bindings ?? [Https()],
            http ?? [Http()],
            mappings ?? [Mapping()],
            ccs ?? Ccs(),
            new DateTime(2026, 12, 1, 10, 0, 0, DateTimeKind.Utc),
            "LAB01");

    [Fact]
    public void SaveAndLoadKeepEverySection()
    {
        var service = new BaselineService(FilePath);
        var snapshot = Capture();

        var (saved, saveError) = service.Save(snapshot);
        Assert.True(saved, saveError);

        var (loaded, loadError) = service.Load();

        Assert.Equal("", loadError);
        Assert.NotNull(loaded);
        Assert.Equal("LAB01", loaded!.Machine);
        Assert.Single(loaded.Bindings);
        Assert.Single(loaded.Mappings);
        Assert.Single(loaded.PlainHttpBindings);
        Assert.Equal("Disabled", loaded.Ccs.Availability);
        Assert.Equal(@"C:\certs", loaded.Ccs.StorePath);
    }

    [Fact]
    public void MissingBaselineReturnsNoError()
    {
        var (snapshot, error) = new BaselineService(FilePath).Load();

        Assert.Null(snapshot);
        Assert.Equal("", error);
    }

    [Fact]
    public void MalformedBaselineIsReported()
    {
        File.WriteAllText(FilePath, "{ not json");

        var (snapshot, error) = new BaselineService(FilePath).Load();

        Assert.Null(snapshot);
        Assert.Contains("Could not read", error, StringComparison.Ordinal);
    }

    [Fact]
    public void SameStateHasNoDrift()
    {
        var service = new BaselineService(FilePath);
        var snapshot = Capture();

        var report = service.Compare(snapshot, [Https()], [Http()], [Mapping()], Ccs());

        Assert.False(report.HasDrift);
        Assert.Empty(report.Rows);
        Assert.Contains("No drift", report.Summary, StringComparison.Ordinal);
    }

    [Fact]
    public void AddedAndRemovedBindingsAreReported()
    {
        var service = new BaselineService(FilePath);
        var snapshot = Capture();

        var report = service.Compare(
            snapshot,
            [Https("Shop", "*:443:shop.example.com", thumbprint: "CCC333")],
            [Http("Shop", "*:80:shop.example.com")],
            Array.Empty<HttpSysSslMapping>(),
            Ccs());

        Assert.Contains(report.Rows, r => r.Category == "Binding" && r.Change == "Removed" && r.Target.Contains("Portal"));
        Assert.Contains(report.Rows, r => r.Category == "Binding" && r.Change == "Added" && r.Target.Contains("Shop"));
        Assert.Contains(report.Rows, r => r.Category == "HTTP.sys mapping" && r.Change == "Removed");
        Assert.Contains(report.Rows, r => r.Category == "Plain HTTP binding" && r.Change == "Added" && r.Target.Contains("Shop"));
    }

    [Fact]
    public void TlsFlagAndCertificateChangesAreSeparateRows()
    {
        var service = new BaselineService(FilePath);
        var snapshot = Capture();

        var report = service.Compare(
            snapshot,
            [Https(flags: 3, thumbprint: "BBB222")],
            [Http()],
            [Mapping(thumbprint: "BBB222")],
            Ccs());

        Assert.Equal(3, report.Rows.Count);
        Assert.Contains(report.Rows, r => r.Category == "TLS flags" && r.Before.Contains("SNI") && r.After.Contains("CCS"));
        Assert.Contains(report.Rows, r => r.Category == "Certificate" && r.After == "BBB222");
        Assert.Contains(report.Rows, r => r.Category == "HTTP.sys certificate" && r.After == "BBB222");
        Assert.DoesNotContain(report.Rows, r => r.Change == "Added" || r.Change == "Removed");
    }

    [Fact]
    public void CcsSettingChangesAreReported()
    {
        var service = new BaselineService(FilePath);
        var snapshot = Capture();

        var changed = Ccs() with
        {
            Availability = CcsAvailability.Enabled,
            StorePath = @"\\share\certs",
            IdentityName = @"CORP\svc-iis",
            HasSharePassword = true
        };

        var report = service.Compare(snapshot, [Https()], [Http()], [Mapping()], changed);

        Assert.Contains(report.Rows, r => r.Category == "CCS state" && r.After == "Enabled");
        Assert.Contains(report.Rows, r => r.Target == "Store path" && r.After == @"\\share\certs");
        Assert.Contains(report.Rows, r => r.Target == "Identity" && r.After == @"CORP\svc-iis");
        Assert.Contains(report.Rows, r => r.Target == "Share password" && r.After == "Yes");
        Assert.DoesNotContain(report.Rows, r => r.Target == "Private-key password");
    }

    [Fact]
    public void ThumbprintCaseDoesNotCountAsDrift()
    {
        var service = new BaselineService(FilePath);
        var snapshot = Capture();

        var report = service.Compare(
            snapshot,
            [Https(thumbprint: "aaa111")],
            [Http()],
            [Mapping(thumbprint: "aaa111")],
            Ccs());

        Assert.False(report.HasDrift);
    }
}
