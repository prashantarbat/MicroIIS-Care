using Microsoft.Win32;
using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;
using Xunit;

namespace MicronIISSSLManager.Tests;

public sealed class TlsHardeningServiceTests
{
    [Fact]
    public void ModernProfileTurnsOffWeakProtocolsCiphersAndHashes()
    {
        var changes = TlsHardeningService.ModernProfile();

        Assert.Contains(changes, c => c.Label == "SSL 2.0 (server) enabled" && Equals(c.TargetValue, 0));
        Assert.Contains(changes, c => c.Label == "SSL 3.0 (client) enabled" && Equals(c.TargetValue, 0));
        Assert.Contains(changes, c => c.Label == "TLS 1.0 (server) enabled" && Equals(c.TargetValue, 0));
        Assert.Contains(changes, c => c.Label == "TLS 1.1 (client) enabled" && Equals(c.TargetValue, 0));
        Assert.Contains(changes, c => c.Label == "TLS 1.2 (server) enabled" && Equals(c.TargetValue, 1));
        Assert.Contains(changes, c => c.Label == "TLS 1.3 (client) enabled" && Equals(c.TargetValue, 1));
        Assert.Contains(changes, c => c.Label == "Cipher Triple DES 168 enabled" && Equals(c.TargetValue, 0));
        Assert.Contains(changes, c => c.Label == "Cipher Triple DES 168/168 enabled" && Equals(c.TargetValue, 0));
        Assert.Contains(changes, c => c.Label == "Cipher RC4 128/128 enabled" && Equals(c.TargetValue, 0));
        Assert.Contains(changes, c => c.Label == "Cipher RC2 128/128 enabled" && Equals(c.TargetValue, 0));
        Assert.Contains(changes, c => c.Label == "Cipher RC2 40/128 enabled" && Equals(c.TargetValue, 0));
        // Windows has no RC2 64/128 key; do not write one.
        Assert.DoesNotContain(changes, c => c.Label.Contains("RC2 64/128", StringComparison.Ordinal));
        Assert.Contains(changes, c => c.Label == "Hash MD5 enabled" && Equals(c.TargetValue, 0));

        var order = Assert.Single(changes, c => c.Name == "Functions");
        var suites = order.TargetValue.ToString()!;
        Assert.StartsWith("TLS_AES_256_GCM_SHA384,TLS_AES_128_GCM_SHA256,TLS_CHACHA20_POLY1305_SHA256", suites, StringComparison.Ordinal);
        Assert.DoesNotContain("RC4", suites, StringComparison.Ordinal);
        Assert.DoesNotContain("3DES", suites, StringComparison.Ordinal);
        Assert.DoesNotContain("CBC", suites, StringComparison.Ordinal);
        Assert.DoesNotContain("_DHE_", suites, StringComparison.Ordinal);
        Assert.DoesNotContain("TLS_RSA_WITH", suites, StringComparison.Ordinal);
        Assert.DoesNotContain("_WITH_CHACHA20", suites, StringComparison.Ordinal);
    }

    [Fact]
    public void ApplyThenVerifyIsClean()
    {
        var store = new MemoryRegistryStore();
        var changes = TlsHardeningService.ModernProfile();

        var (applied, error) = TlsHardeningService.Apply(changes, store);

        Assert.Equal("", error);
        Assert.Equal(changes.Count, applied);
        Assert.Empty(TlsHardeningService.Verify(changes, store));
        Assert.Equal("0 (disabled)", TlsHardeningService.CurrentText(
            changes.First(c => c.Label == "SSL 3.0 (server) enabled"), store));
    }

    [Fact]
    public void VerifyFindsAValueThatChangedBack()
    {
        var store = new MemoryRegistryStore();
        var changes = TlsHardeningService.ModernProfile();
        TlsHardeningService.Apply(changes, store);

        var tls12 = changes.First(c => c.Label == "TLS 1.2 (server) enabled");
        store.SetValue(tls12.Path, tls12.Name, 0, RegistryValueKind.DWord);

        var mismatches = TlsHardeningService.Verify(changes, store);

        Assert.Single(mismatches);
        Assert.Equal(tls12.Label, mismatches[0].Label);
    }

    [Fact]
    public void BackupAndRestorePutTheOldValuesBack()
    {
        var store = new MemoryRegistryStore();
        var changes = TlsHardeningService.ModernProfile();
        var ssl2 = changes.First(c => c.Label == "SSL 2.0 (server) enabled");
        store.SetValue(ssl2.Path, ssl2.Name, 1, RegistryValueKind.DWord);

        var backup = TlsHardeningService.CreateBackup(changes, store);
        TlsHardeningService.Apply(changes, store);
        Assert.Equal(0, Convert.ToInt32(store.GetValue(ssl2.Path, ssl2.Name)));

        var (restored, error) = TlsHardeningService.Restore(backup, store);

        Assert.Equal("", error);
        Assert.Equal(changes.Count, restored);
        Assert.Equal(1, Convert.ToInt32(store.GetValue(ssl2.Path, ssl2.Name)));
        Assert.Null(store.GetValue(changes.First(c => c.Label == "TLS 1.3 (server) enabled").Path, "Enabled"));
    }

    [Fact]
    public void AuditFlagsAMachineWithoutSchannelPolicy()
    {
        var finding = TlsHardeningService.Audit(new MemoryRegistryStore());

        Assert.NotNull(finding);
        Assert.Equal("Warning", finding.Severity);
        Assert.Equal(FindingActionKind.HardenTls, finding.ActionKind);
        Assert.Contains("SSL 3.0", finding.Message, StringComparison.Ordinal);
        Assert.Contains("3DES", finding.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void AuditIsQuietAfterTheModernProfile()
    {
        var store = new MemoryRegistryStore();
        TlsHardeningService.Apply(TlsHardeningService.ModernProfile(), store);

        Assert.Null(TlsHardeningService.Audit(store));
    }

    [Fact]
    public void AuditRaisesCriticalWhenSsl3IsExplicitlyOn()
    {
        var store = new MemoryRegistryStore();
        const string ssl3 = @"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 3.0\Server";
        store.SetValue(ssl3, "Enabled", 1, RegistryValueKind.DWord);
        store.SetValue(ssl3, "DisabledByDefault", 0, RegistryValueKind.DWord);

        var finding = TlsHardeningService.Audit(store);

        Assert.NotNull(finding);
        Assert.Equal("Critical", finding.Severity);
    }

    [Fact]
    public void AuditDropsACipherThatIsExplicitlyOff()
    {
        var store = new MemoryRegistryStore();
        const string des = @"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Ciphers\Triple DES 168";
        store.SetValue(des, "Enabled", 0, RegistryValueKind.DWord);

        var finding = TlsHardeningService.Audit(store);

        Assert.NotNull(finding);
        Assert.DoesNotContain("3DES", finding.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void CompatibilityProfileKeepsTls10And11ButTurnsOffTheRest()
    {
        var changes = TlsHardeningService.CompatibilityProfile();

        var tls10 = changes.First(c => c.Label == "TLS 1.0 (server) enabled");
        Assert.Equal(1, tls10.TargetValue);
        Assert.Contains(changes, c => c.Label == "TLS 1.1 (client) enabled" && Equals(c.TargetValue, 1));
        Assert.Contains(changes, c => c.Label == "SSL 3.0 (server) enabled" && Equals(c.TargetValue, 0));
        Assert.Contains(changes, c => c.Label == "Cipher Triple DES 168 enabled" && Equals(c.TargetValue, 0));
        Assert.Contains(changes, c => c.Label == "Hash MD5 enabled" && Equals(c.TargetValue, 0));

        var suites = changes.First(c => c.Name == "Functions").TargetValue.ToString()!;
        Assert.Contains("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", suites, StringComparison.Ordinal);
        Assert.Contains("TLS_RSA_WITH_AES_128_CBC_SHA", suites, StringComparison.Ordinal);
        Assert.DoesNotContain("3DES", suites, StringComparison.Ordinal);
        Assert.DoesNotContain("RC4", suites, StringComparison.Ordinal);
        Assert.DoesNotContain("NULL", suites, StringComparison.Ordinal);
    }

    [Fact]
    public void CompatibilityProfileStillRaisesTheProtocolWarning()
    {
        var store = new MemoryRegistryStore();
        TlsHardeningService.Apply(TlsHardeningService.CompatibilityProfile(), store);

        var finding = TlsHardeningService.Audit(store);

        Assert.NotNull(finding);
        Assert.Contains("TLS 1.0", finding.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("SSL 3.0", finding.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("3DES", finding.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void DisabledByDefaultReadsByItsOwnName()
    {
        var changes = TlsHardeningService.ModernProfile();

        Assert.Equal("1 (disabled by default)",
            changes.First(c => c.Label == "SSL 3.0 (server) disabled by default").TargetText);
        Assert.Equal("0 (not disabled by default)",
            changes.First(c => c.Label == "TLS 1.2 (server) enabled by default").TargetText);
        Assert.Equal("0 (disabled)",
            changes.First(c => c.Label == "SSL 3.0 (server) enabled").TargetText);

        var store = new MemoryRegistryStore();
        var tls12 = changes.First(c => c.Label == "TLS 1.2 (server) enabled by default");
        store.SetValue(tls12.Path, tls12.Name, 1, RegistryValueKind.DWord);
        Assert.Equal("1 (disabled by default)", TlsHardeningService.CurrentText(tls12, store));
    }

    [Fact]
    public void RestoreReadBackFindsAValueAnotherPolicyChanged()
    {
        var store = new MemoryRegistryStore();
        var changes = TlsHardeningService.ModernProfile();
        TlsHardeningService.Apply(changes, store);
        var backup = TlsHardeningService.CreateBackup(changes, store);
        TlsHardeningService.Restore(backup, store);
        Assert.Empty(TlsHardeningService.VerifyBackup(backup, store));

        var md5 = changes.First(c => c.Label == "Hash MD5 enabled");
        store.SetValue(md5.Path, md5.Name, 1, RegistryValueKind.DWord);

        var wrong = TlsHardeningService.VerifyBackup(backup, store);

        Assert.Single(wrong);
        Assert.Contains("MD5", wrong[0], StringComparison.Ordinal);
    }

    [Fact]
    public void MultiStringOrderStillReadsAndCompares()
    {
        var store = new MemoryRegistryStore();
        var order = TlsHardeningService.ModernProfile().First(c => c.Name == "Functions");
        var suites = TlsHardeningService.ModernSuiteOrder.Split(',');
        store.SetValue(order.Path, order.Name, suites, RegistryValueKind.MultiString);

        Assert.True(TlsHardeningService.Matches(order, store));
        var shown = TlsHardeningService.CurrentText(order, store);
        Assert.StartsWith("TLS_AES_256_GCM_SHA384,TLS_AES_128_GCM_SHA256", shown, StringComparison.Ordinal);
        Assert.DoesNotContain("System.String", shown, StringComparison.Ordinal);

        var backup = TlsHardeningService.CreateBackup([order], store);
        store.SetValue(order.Path, order.Name, "TLS_AES_256_GCM_SHA384", RegistryValueKind.String);
        var (restored, error) = TlsHardeningService.Restore(backup, store);

        Assert.Equal("", error);
        Assert.Equal(1, restored);
        Assert.IsType<string[]>(store.GetValue(order.Path, order.Name));
    }

    [Fact]
    public void RegFileHasTheHeaderAndDwordValues()
    {
        var text = TlsHardeningService.ToRegFile(TlsHardeningService.ModernProfile());

        Assert.StartsWith("Windows Registry Editor Version 5.00", text);
        Assert.Contains(@"[HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\SSL 2.0\Server]", text);
        Assert.Contains("\"Enabled\"=dword:00000000", text);
        Assert.Contains("\"Functions\"=\"TLS_AES_256_GCM_SHA384", text);
    }

    private sealed class MemoryRegistryStore : IRegistryStore
    {
        private readonly Dictionary<(string Path, string Name), object> _values = new();

        public object? GetValue(string path, string name) =>
            _values.TryGetValue((path, name), out var value) ? value : null;

        public void SetValue(string path, string name, object value, RegistryValueKind kind) =>
            _values[(path, name)] = value;

        public void DeleteValue(string path, string name) => _values.Remove((path, name));
    }
}
