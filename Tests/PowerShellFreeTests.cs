using System.Security;
using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;
using Xunit;

namespace MicronIISSSLManager.Tests;

public sealed class PowerShellFreeTests
{
    private sealed class FakeCcsConfigStore : ICcsConfigStore
    {
        public CcsNativeSnapshot SnapshotToReturn { get; set; } = new(
            IisConfigured: true,
            FeatureInstalled: true,
            KeyExists: true,
            Values: new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase));

        public string? LastStorePath { get; private set; }
        public string? LastShareIdentity { get; private set; }
        public bool HadSharePassword { get; private set; }
        public bool HadPrivateKeyPassword { get; private set; }
        public bool DisableCalled { get; private set; }
        public bool ClearCalled { get; private set; }

        public CcsNativeSnapshot ReadSnapshot() => SnapshotToReturn;

        public CcsAdminResult EnableOrConfigure(
            string storePath,
            string shareIdentity,
            SecureString? sharePassword,
            SecureString? privateKeyPassword)
        {
            LastStorePath = storePath;
            LastShareIdentity = shareIdentity;
            HadSharePassword = sharePassword is not null;
            HadPrivateKeyPassword = privateKeyPassword is not null;
            return new CcsAdminResult(true, "");
        }

        public CcsAdminResult Disable()
        {
            DisableCalled = true;
            return new CcsAdminResult(true, "");
        }

        public CcsAdminResult Clear()
        {
            ClearCalled = true;
            return new CcsAdminResult(true, "");
        }
    }

    [Fact]
    public void CcsProbeMapsInstalledEnabledDisabledAndMissingStatesNatively()
    {
        var empty = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        var noIis = CcsCommandProbe.FromSnapshot(new CcsNativeSnapshot(false, false, false, empty));
        Assert.False(noIis.Ok);
        Assert.Contains("IIS configuration", noIis.Error, StringComparison.OrdinalIgnoreCase);

        var noFeature = CcsCommandProbe.FromSnapshot(new CcsNativeSnapshot(true, false, false, empty));
        Assert.False(noFeature.Ok);
        Assert.Contains("Web-CertProvider", noFeature.Error, StringComparison.OrdinalIgnoreCase);

        var notConfiguredYet = CcsCommandProbe.FromSnapshot(new CcsNativeSnapshot(true, true, false, empty));
        Assert.True(notConfiguredYet.Ok);
        Assert.Equal("False", notConfiguredYet.Values["Enabled"]);

        var keyMissingEnabled = CcsCommandProbe.FromSnapshot(new CcsNativeSnapshot(true, true, true, empty));
        Assert.False(keyMissingEnabled.Ok);
        Assert.Contains("Enabled", keyMissingEnabled.Error, StringComparison.OrdinalIgnoreCase);

        var configured = CcsCommandProbe.FromSnapshot(new CcsNativeSnapshot(
            true,
            true,
            true,
            new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["Enabled"] = "True",
                ["CertStoreLocation"] = @"\\fileserver\ccs",
                ["UserName"] = @"CORP\ccsreader",
                ["Password"] = "secret-value",
                ["PrivateKeyPassword"] = "pfx-secret"
            }));

        Assert.True(configured.Ok);
        Assert.Equal("True", configured.Values["Enabled"]);
        Assert.Equal(@"\\fileserver\ccs", configured.Values["CertStoreLocation"]);
        Assert.Equal(@"CORP\ccsreader", configured.Values["UserName"]);
        Assert.Equal("configured", configured.Values["Password"]);
        Assert.Equal("configured", configured.Values["PrivateKeyPassword"]);
    }

    [Fact]
    public void CcsNativeStoreParsesEnabledVariantsAndProtectsSecretsWithDpapi()
    {
        Assert.True(CcsNativeStore.TryParseEnabledValue(1, out var e1) && e1);
        Assert.True(CcsNativeStore.TryParseEnabledValue(0, out var e0) && !e0);
        Assert.True(CcsNativeStore.TryParseEnabledValue(1L, out var eL) && eL);
        Assert.True(CcsNativeStore.TryParseEnabledValue("true", out var eStr) && eStr);
        Assert.True(CcsNativeStore.TryParseEnabledValue("0", out var eNum) && !eNum);
        Assert.False(CcsNativeStore.TryParseEnabledValue(null, out _));

        using var secret = new SecureString();
        foreach (var ch in "MyCcs$ecret123")
            secret.AppendChar(ch);
        secret.MakeReadOnly();

        var protectedBytes = CcsNativeStore.ProtectSecretLocalMachine(secret);
        Assert.NotEmpty(protectedBytes);
        Assert.DoesNotContain((byte)'M', protectedBytes.Take(4));

        using var emptySecret = new SecureString();
        emptySecret.MakeReadOnly();
        Assert.NotEmpty(CcsNativeStore.ProtectSecretLocalMachine(emptySecret));
    }

    [Fact]
    public void CcsAdminServiceDelegatesNativeOperationsAndSnapshotRestore()
    {
        var store = new FakeCcsConfigStore();
        var admin = new CcsAdminService(store);

        var blank = admin.EnableOrConfigure(false, "   ", "user", null, null);
        Assert.False(blank.Ok);

        using var pwd = new SecureString();
        pwd.AppendChar('a');
        pwd.MakeReadOnly();

        var configured = admin.EnableOrConfigure(false, @"  \\fileserver\ccs  ", @"  CORP\svc  ", pwd, null);
        Assert.True(configured.Ok);
        Assert.Equal(@"\\fileserver\ccs", store.LastStorePath);
        Assert.Equal(@"CORP\svc", store.LastShareIdentity);
        Assert.True(store.HadSharePassword);
        Assert.False(store.HadPrivateKeyPassword);

        Assert.True(admin.Disable().Ok);
        Assert.True(store.DisableCalled);

        Assert.True(admin.Clear().Ok);
        Assert.True(store.ClearCalled);

        var disabledSnapshot = new CcsBackupRecord { Availability = nameof(CcsAvailability.Disabled) };
        Assert.True(admin.RestoreSnapshot(disabledSnapshot, currentlyEnabled: false, null, null).Ok);

        var missingPathSnapshot = new CcsBackupRecord { Availability = nameof(CcsAvailability.Enabled), StorePath = "" };
        Assert.False(admin.RestoreSnapshot(missingPathSnapshot, currentlyEnabled: false, null, null).Ok);
    }

    [Fact]
    public void FarmInventoryParsesApplicationHostAndAppCmdXmlWithoutPowerShell()
    {
        const string appHostXml = """
            <configuration>
              <system.applicationHost>
                <sites>
                  <site name="Shop" id="1">
                    <bindings>
                      <binding protocol="http" bindingInformation="*:80:shop.example" />
                      <binding protocol="https" bindingInformation="*:443:shop.example" sslFlags="1" />
                      <binding protocol="https" bindingInformation="*:443:ccs.example" sslFlags="3" />
                      <binding protocol="https" bindingInformation="10.0.0.5:8443:" sslFlags="0" />
                    </bindings>
                  </site>
                </sites>
              </system.applicationHost>
            </configuration>
            """;

        var now = new DateTime(2026, 6, 1, 0, 0, 0, DateTimeKind.Local);
        var rows = FarmInventoryService.ParseIisSiteBindingsXml(
            "web01",
            appHostXml,
            windowDays: 30,
            referenceNow: now,
            ccsStatus: "Enabled",
            resolveHttpSys: (_, port, host, sslFlags) =>
            {
                if ((sslFlags & 1) != 0 && host == "shop.example" && port == 443)
                    return new FarmInventoryService.HttpSysBindingEntry("AABBCC", "My");
                if (sslFlags == 0 && port == 8443)
                    return new FarmInventoryService.HttpSysBindingEntry("DDEEFF", "WebHosting");
                return null;
            },
            resolveCertificate: (store, thumb) =>
            {
                if (store == "My" && thumb == "AABBCC")
                    return new FarmInventoryService.RemoteCertLookupResult(true, "", now.AddDays(10));
                if (store == "WebHosting" && thumb == "DDEEFF")
                    return new FarmInventoryService.RemoteCertLookupResult(false, "Win32 error 5", null);
                return new FarmInventoryService.RemoteCertLookupResult(true, "", null);
            });

        Assert.Equal(3, rows.Count);

        var sni = Assert.Single(rows, r => r.HostName == "shop.example");
        Assert.Equal("SNI", sni.SslMode);
        Assert.Equal("AABBCC", sni.CertificateThumbprint);
        Assert.Equal("2026-06-11", sni.CertificateExpiry);
        Assert.Equal("Expires within 30 days", sni.CertificateStatus);
        Assert.Equal("Enabled", sni.CcsStatus);

        var ccs = Assert.Single(rows, r => r.HostName == "ccs.example");
        Assert.Equal("CCS + SNI", ccs.SslMode);
        Assert.Equal("Check HTTP.sys / CCS", ccs.CertificateStatus);

        var ip = Assert.Single(rows, r => r.BindingInformation == "10.0.0.5:8443:");
        Assert.Equal("IP-based / no SNI", ip.SslMode);
        Assert.Equal("DDEEFF", ip.CertificateThumbprint);
        Assert.Contains("unreachable", ip.CertificateStatus, StringComparison.OrdinalIgnoreCase);

        const string appCmdXml = """
            <appcmd>
              <SITE SITE.NAME="Portal" SITE.ID="2">
                <site name="Portal" id="2">
                  <bindings>
                    <binding protocol="https" bindingInformation="*:443:portal.example" sslFlags="1" certificateHash="112233" certificateStoreName="My" />
                  </bindings>
                </site>
              </SITE>
            </appcmd>
            """;

        var appCmdRows = FarmInventoryService.ParseIisSiteBindingsXml(
            "web02",
            appCmdXml,
            windowDays: 30,
            referenceNow: now,
            ccsStatus: "Disabled",
            resolveHttpSys: (_, _, _, _) => null,
            resolveCertificate: (_, _) => new FarmInventoryService.RemoteCertLookupResult(true, "", now.AddDays(90)));

        var portal = Assert.Single(appCmdRows);
        Assert.Equal("Portal", portal.SiteName);
        Assert.Equal("112233", portal.CertificateThumbprint);
        Assert.Equal("Present", portal.CertificateStatus);
    }

    [Fact]
    public void FarmInventoryHostValidationAndIpv6UncMappingAreSafe()
    {
        Assert.True(FarmInventoryService.IsValidHostTarget("web01.corp.local"));
        Assert.True(FarmInventoryService.IsValidHostTarget("10.0.0.15"));
        Assert.False(FarmInventoryService.IsValidHostTarget("web01;powershell.exe"));
        Assert.False(FarmInventoryService.IsValidHostTarget("web01 && calc"));
        Assert.False(FarmInventoryService.IsValidHostTarget(@"..\web01"));

        Assert.Equal("web01", FarmInventoryService.ToUncHost("web01"));
        Assert.Equal("fe80--1.ipv6-literal.net", FarmInventoryService.ToUncHost("fe80::1"));
    }
}
