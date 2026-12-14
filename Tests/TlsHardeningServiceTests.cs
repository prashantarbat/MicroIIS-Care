using Microsoft.Win32;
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
        Assert.Contains("TLS_AES_256_GCM_SHA384", order.TargetValue.ToString());
        Assert.DoesNotContain("RC4", order.TargetValue.ToString());
        Assert.DoesNotContain("3DES", order.TargetValue.ToString());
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
