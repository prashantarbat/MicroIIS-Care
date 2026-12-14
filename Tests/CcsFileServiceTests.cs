using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using MicronIISSSLManager.Services;
using Xunit;

namespace MicronIISSSLManager.Tests;

public sealed class CcsFileServiceTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"micron-ssl-tests-{Guid.NewGuid():N}");
    private readonly string _store;
    private readonly string _backups;
    private readonly CcsFileService _service;

    public CcsFileServiceTests()
    {
        _store = Path.Combine(_root, "ccs");
        _backups = Path.Combine(_root, "backups");
        Directory.CreateDirectory(_store);
        _service = new CcsFileService(new BackupService(_backups));
    }

    [Fact]
    public void ManualImportRefusesAnExistingHostFile()
    {
        var source = WritePfx("source.pfx", "example.com");
        var existing = Path.Combine(_store, "example.com.pfx");
        byte[] existingBytes = [1, 2, 3, 4];
        File.WriteAllBytes(existing, existingBytes);

        var preview = _service.Inspect(source, "example.com", _store, null);

        Assert.False(preview.Ok);
        Assert.Contains("already exists", preview.Error, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(existingBytes, File.ReadAllBytes(existing));
    }

    [Fact]
    public void ApplyRefusesAFileCreatedAfterManualImportValidation()
    {
        var source = WritePfx("source.pfx", "example.com");
        var preview = _service.Inspect(source, "example.com", _store, null);
        Assert.True(preview.Ok);

        var target = Path.Combine(_store, preview.FileName);
        byte[] competingBytes = [5, 6, 7, 8];
        File.WriteAllBytes(target, competingBytes);

        var result = _service.Apply(preview);

        Assert.False(result.Ok);
        Assert.Contains("not overwritten", result.Error, StringComparison.OrdinalIgnoreCase);
        Assert.Equal(competingBytes, File.ReadAllBytes(target));
    }

    [Fact]
    public void ConfirmedRenewalReplacesFileAndCanRestoreItsBackup()
    {
        var oldBytes = CreatePfx("example.com");
        var newBytes = CreatePfx("example.com");
        var target = Path.Combine(_store, "example.com.pfx");
        File.WriteAllBytes(target, oldBytes);
        var source = Path.Combine(_root, "renewal.pfx");
        File.WriteAllBytes(source, newBytes);

        var preview = _service.Inspect(source, "example.com", _store, null, allowReplace: true);
        Assert.True(preview.Ok);
        Assert.True(preview.ReplacesExisting);

        var result = _service.Apply(preview);

        Assert.True(result.Ok, result.Error);
        Assert.NotNull(result.Backup);
        Assert.Equal(newBytes, File.ReadAllBytes(target));

        var restored = _service.Restore(result.Backup!);

        Assert.True(restored.Ok, restored.Error);
        Assert.Equal(oldBytes, File.ReadAllBytes(target));
    }

    [Fact]
    public void WildcardNameAndCoverageUseSingleLeftmostLabel()
    {
        Assert.Equal("_.example.com.pfx", CcsService.CcsFileNameForHost("*.example.com"));
        var wildcardPfx = WritePfx("wildcard.pfx", "*.example.com");

        Assert.True(PfxFile.Inspect(wildcardPfx, "web.example.com", null).Ok);
        Assert.False(PfxFile.Inspect(wildcardPfx, "a.web.example.com", null).Ok);
    }

    [Fact]
    public void StoreListingFailureIsNotReportedAsAnEmptyInventory()
    {
        var missingFolder = Path.Combine(_root, "missing");

        var files = new CcsService().ReadStoreFiles(missingFolder, out var error);

        Assert.Empty(files);
        Assert.Contains("could not be listed", error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void BackupReaderReportsMalformedRecordsWithoutHidingOtherRecords()
    {
        Directory.CreateDirectory(_backups);
        File.WriteAllText(Path.Combine(_backups, "broken.json"), "{ invalid");

        var records = new BackupService(_backups).GetBackups(out var warnings);

        Assert.Empty(records);
        Assert.Contains(warnings, warning => warning.Contains("broken.json", StringComparison.OrdinalIgnoreCase));
    }

    private string WritePfx(string fileName, string dnsName)
    {
        var path = Path.Combine(_root, fileName);
        File.WriteAllBytes(path, CreatePfx(dnsName));
        return path;
    }

    private static byte[] CreatePfx(string dnsName)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest(
            $"CN={dnsName}",
            key,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);
        var names = new SubjectAlternativeNameBuilder();
        names.AddDnsName(dnsName);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(
            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment,
            critical: true));

        using var certificate = request.CreateSelfSigned(
            DateTimeOffset.Now.AddMinutes(-5),
            DateTimeOffset.Now.AddYears(2));
        return certificate.Export(X509ContentType.Pfx);
    }

    public void Dispose()
    {
        if (Directory.Exists(_root))
            Directory.Delete(_root, recursive: true);
    }
}
