using System.IO.Compression;
using System.Security;
using System.Security.Cryptography.X509Certificates;
using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;
using Xunit;

namespace MicronIISSSLManager.Tests;

public sealed class CSharpWorkflowTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"micron-csharp-tests-{Guid.NewGuid():N}");

    [Fact]
    public void SelfSignedCertServiceBuildsRsaAndEcdsaSanCertificatesWithoutPowerShell()
    {
        Directory.CreateDirectory(_root);

        var parsed = SelfSignedCertService.ParseSubjectAltNames("app.internal, *.app.internal; 127.0.0.1 [::1]");
        Assert.Equal(["app.internal", "*.app.internal", "127.0.0.1", "::1"], parsed);

        var service = new SelfSignedCertService();
        using var pwd = new SecureString();
        foreach (var ch in "TestPass#2026")
            pwd.AppendChar(ch);
        pwd.MakeReadOnly();

        var pfxPath = Path.Combine(_root, "app.internal.pfx");
        var rsaResult = service.Create(new SelfSignedCertOptions(
            CommonName: "app.internal",
            SubjectAltNames: ["app.internal", "127.0.0.1"],
            FriendlyName: "App Internal",
            KeyAlgorithm: "RSA 2048",
            ValidityDays: 90,
            Exportable: true,
            InstallToLocalMachine: false,
            PfxOutputPath: pfxPath,
            PfxPassword: pwd));

        Assert.True(rsaResult.Ok, rsaResult.Error);
        Assert.True(File.Exists(pfxPath));
        Assert.NotEmpty(rsaResult.Thumbprint);

        using (var loaded = X509CertificateLoader.LoadPkcs12FromFile(pfxPath, "TestPass#2026", X509KeyStorageFlags.EphemeralKeySet))
        {
            Assert.True(loaded.HasPrivateKey);
            Assert.Contains("app.internal", loaded.Subject, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("app.internal", CertificateService.GetDnsNames(loaded));
            Assert.True(CertificateService.CoversHost(loaded, "127.0.0.1"));
            var eku = Assert.Single(loaded.Extensions.OfType<X509EnhancedKeyUsageExtension>());
            Assert.Contains(eku.EnhancedKeyUsages.Cast<System.Security.Cryptography.Oid>(), oid => oid.Value == "1.3.6.1.5.5.7.3.1");
        }

        // Refuses to overwrite an existing PFX file.
        var overwriteAttempt = service.Create(new SelfSignedCertOptions(
            "app.internal", ["app.internal"], "", "RSA 2048", 90, true, false, pfxPath, pwd));
        Assert.False(overwriteAttempt.Ok);
        Assert.Contains("already exists", overwriteAttempt.Error, StringComparison.OrdinalIgnoreCase);

        // ECDSA P-256 build succeeds purely in memory.
        var ecdsaBuilt = service.BuildPfx(new SelfSignedCertOptions(
            "ecdsa.internal", ["ecdsa.internal"], "", "ECDSA P-256", 365, false, false, Path.Combine(_root, "ecdsa.pfx"), null));
        Assert.True(ecdsaBuilt.Ok, ecdsaBuilt.Error);
        using var ecdsaLoaded = X509CertificateLoader.LoadPkcs12(ecdsaBuilt.PfxBytes, null, X509KeyStorageFlags.EphemeralKeySet);
        Assert.True(ecdsaLoaded.HasPrivateKey);
        Assert.Equal("1.2.840.10045.2.1", ecdsaLoaded.GetKeyAlgorithm());
    }

    [Fact]
    public void SelfSignedCertServiceRejectsInvalidInputs()
    {
        var service = new SelfSignedCertService();

        var missingHost = service.Create(new SelfSignedCertOptions("", [], "", "RSA 2048", 365, false, false, Path.Combine(_root, "a.pfx")));
        Assert.False(missingHost.Ok);

        var badDays = service.Create(new SelfSignedCertOptions("host.local", [], "", "RSA 2048", 0, false, false, Path.Combine(_root, "b.pfx")));
        Assert.False(badDays.Ok);

        var noDest = service.Create(new SelfSignedCertOptions("host.local", [], "", "RSA 2048", 30, false, false, null));
        Assert.False(noDest.Ok);
    }

    [Fact]
    public void ReportExportBuildsEscapedCisChecklistCsvAndDiagnosticsZipBundle()
    {
        Directory.CreateDirectory(_root);

        List<CisBenchmarkItem> cisItems =
        [
            new CisBenchmarkItem
            {
                Id = "1.2",
                Level = "L1",
                Control = "Host headers, quoted \"check\"",
                Current = "Disabled",
                Target = "Enabled",
                Status = CisIisBenchmarkService.NotCompliant,
                Kind = CisBenchmarkKind.IisConfiguration,
                Guidance = "Enable host headers."
            }
        ];

        var csv = ReportExportService.BuildCisChecklistCsv(cisItems);
        Assert.Contains("Id,Level,Control,Current,Target,Status,CanApply,Guidance", csv, StringComparison.Ordinal);
        Assert.Contains("\"Host headers, quoted \"\"check\"\"\"", csv, StringComparison.Ordinal);

        var snapshot = new ReportExportService.SnapshotInput(
            DateTime.Now,
            "WEB-TEST",
            Array.Empty<BindingRecord>(),
            Array.Empty<SslMappingRow>(),
            Array.Empty<CertificateHygieneRow>(),
            new CcsState { Availability = CcsAvailability.Disabled, Detail = "Disabled" },
            Array.Empty<CcsBindingResolution>(),
            Array.Empty<CcsCertificateFile>(),
            Array.Empty<RenewalRow>(),
            ["[Warning] Sample finding"]);

        var settings = new AppSettings
        {
            BackupFolder = Path.Combine(_root, "backups"),
            HandoffFolder = Path.Combine(_root, "handoff"),
            AcmeClientPath = Path.Combine(_root, "missing.exe")
        };

        var zipPath = Path.Combine(_root, "bundle.zip");
        var bundle = DiagnosticsBundleService.Export(zipPath, snapshot, settings, cisItems);

        Assert.True(bundle.Ok, bundle.Error);
        Assert.True(File.Exists(zipPath));

        using var archive = ZipFile.OpenRead(zipPath);
        var entryNames = archive.Entries.Select(e => e.FullName).ToHashSet(StringComparer.OrdinalIgnoreCase);
        Assert.Contains("compliance-report.pdf", entryNames);
        Assert.Contains("compliance-report.html", entryNames);
        Assert.Contains("compliance-snapshot.json", entryNames);
        Assert.Contains("bindings-report.csv", entryNames);
        Assert.Contains("cis-iis10-checklist.csv", entryNames);
        Assert.Contains("iis-security-patches.csv", entryNames);
        Assert.Contains("readiness-report.txt", entryNames);
        Assert.Contains("manifest.txt", entryNames);
    }

    private sealed class FakeWindowsUpdateSession : IWindowsUpdateSession
    {
        public IReadOnlyList<WindowsUpdateCandidate> Pending { get; set; } = Array.Empty<WindowsUpdateCandidate>();
        public int ResultCode { get; set; } = 2;
        public bool RebootRequired { get; set; }
        public string Error { get; set; } = "";
        public List<WindowsUpdateCandidate> LastInstalled { get; } = [];

        public IReadOnlyList<WindowsUpdateCandidate> SearchPendingUpdates()
        {
            LastInstalled.Clear();
            return Pending;
        }

        public (int ResultCode, bool RebootRequired, string Error) DownloadAndInstall(
            IReadOnlyList<WindowsUpdateCandidate> candidates,
            IProgress<string>? progress)
        {
            progress?.Report("Downloading test update...");
            LastInstalled.AddRange(candidates);
            return (ResultCode, RebootRequired, Error);
        }
    }

    [Fact]
    public async Task WindowsUpdatePatchInstallerMatchesForcesAndHandlesErrorsNatively()
    {
        var patchCheck = new IisPatchCheckResult
        {
            WindowsText = "Windows Server 2022",
            IisInstalled = true,
            SourceText = "Built-in test feed",
            Items =
            [
                new IisPatchVulnerability
                {
                    Cve = "CVE-2026-105519",
                    CvssDisplay = "8.1 (Critical)",
                    CvssScore = "8.1",
                    CvssVector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                    Severity = "Critical",
                    Title = "IIS fix",
                    State = IisPatchState.MissingPatch,
                    StatusText = "Fix needed",
                    FixText = "Install KB5049981",
                    Detail = "Needs KB5049981 or KB5050001."
                },
                new IisPatchVulnerability
                {
                    Cve = "CVE-2026-145705",
                    Severity = "Critical",
                    Title = "HTTP.sys fix",
                    State = IisPatchState.Patched,
                    StatusText = "Patched",
                    FixText = "Already installed (KB5049900)"
                }
            ]
        };

        var kbs = WindowsUpdatePatchInstaller.ExtractTargetKbs(patchCheck);
        Assert.Equal(["KB5049981", "KB5050001"], kbs);

        var patchesCsv = ReportExportService.BuildIisPatchesCsv(patchCheck);
        Assert.Contains("CVE,CVSS,CVSS_Score,CVSS_Vector,Severity,Problem,WhatItDoes,Exploited,YourServer,WhatToDo,Detail,Windows,CheckedSource", patchesCsv, StringComparison.Ordinal);
        Assert.Contains("CVE-2026-105519", patchesCsv, StringComparison.Ordinal);
        Assert.Contains("8.1 (Critical)", patchesCsv, StringComparison.Ordinal);
        Assert.Contains("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", patchesCsv, StringComparison.Ordinal);

        // Non-admin refuses cleanly.
        var journalCalls = new List<(string Action, bool Ok)>();
        var nonAdmin = new WindowsUpdatePatchInstaller(new FakeWindowsUpdateSession(), () => false, (a, _, _, _, ok) => journalCalls.Add((a, ok)));
        var denied = await nonAdmin.ScanAndInstallAsync(kbs, forceAllPendingSecurityUpdates: false);
        Assert.False(denied.Ok);
        Assert.Contains("Administrator", denied.Summary, StringComparison.OrdinalIgnoreCase);

        // Exact KB match installs and reports reboot.
        var session = new FakeWindowsUpdateSession
        {
            RebootRequired = true,
            Pending =
            [
                new WindowsUpdateCandidate("2026-12 Cumulative Update (KB5049981)", ["5049981"], IsSecurityOrCritical: true, EulaAccepted: true, new object()),
                new WindowsUpdateCandidate("Optional Non-Security Update (KB9999999)", ["9999999"], IsSecurityOrCritical: false, EulaAccepted: true, new object()),
                new WindowsUpdateCandidate("Security Intelligence Update (KB5055555)", ["5055555"], IsSecurityOrCritical: true, EulaAccepted: true, new object())
            ]
        };

        var installer = new WindowsUpdatePatchInstaller(session, () => true, (a, _, _, _, ok) => journalCalls.Add((a, ok)));
        var exact = await installer.ScanAndInstallAsync(kbs, forceAllPendingSecurityUpdates: false);
        Assert.True(exact.Ok);
        Assert.True(exact.NeedsRestart);
        Assert.Equal(1, exact.InstalledCount);
        Assert.Single(session.LastInstalled);
        Assert.Contains(journalCalls, j => j.Action == "IIS security patch install" && j.Ok);

        // Force mode selects both matching KB and all pending Security/Critical updates.
        var forced = await installer.ScanAndInstallAsync(["KB1111111"], forceAllPendingSecurityUpdates: true);
        Assert.True(forced.Ok);
        Assert.Equal(2, forced.InstalledCount);
        Assert.Equal(2, session.LastInstalled.Count);

        // WUSA exit codes are explained cleanly.
        Assert.True(WindowsUpdatePatchInstaller.InterpretWusaExitCode(0, "a.msu").Ok);
        var reboot = WindowsUpdatePatchInstaller.InterpretWusaExitCode(3010, "a.msu");
        Assert.True(reboot.Ok && reboot.NeedsRestart);
        Assert.True(WindowsUpdatePatchInstaller.InterpretWusaExitCode(2359302, "a.msu").Ok);
        Assert.False(WindowsUpdatePatchInstaller.InterpretWusaExitCode(unchecked((int)0x80240017), "a.msu").Ok);
    }

    private sealed class FakeTaskBackend : IScheduledTaskBackend
    {
        public string LastArgs { get; private set; } = "";
        public bool Created { get; private set; }
        public bool Deleted { get; private set; }

        public ScheduledAuditStatus Inspect(string taskName) =>
            new(Created, Created, "2026-12-27 08:00", "—", LastArgs, "");

        public (bool Ok, string Error) CreateOrUpdate(string taskName, string executablePath, string arguments, ScheduledAuditConfig config)
        {
            Created = true;
            LastArgs = arguments;
            return (true, "");
        }

        public (bool Ok, string Error) Delete(string taskName)
        {
            Created = false;
            Deleted = true;
            return (true, "");
        }
    }

    [Fact]
    public void ScheduledTaskServiceValidatesAndBuildsAuditArgumentsWithoutPowerShell()
    {
        var backend = new FakeTaskBackend();
        var service = new ScheduledTaskService(backend);

        var badUrl = service.Save(new ScheduledAuditConfig(true, true, 8, 0, true, false, true, "ftp://bad"), @"C:\App\MICRO-ISS-Manager.exe");
        Assert.False(badUrl.Ok);

        var ok = service.Save(
            new ScheduledAuditConfig(true, true, 8, 30, IncludeTlsProbe: true, IncludeTlsAudit: true, FailOnWarning: true, WebhookUrl: "https://hooks.example/ssl"),
            @"C:\App\MICRO-ISS-Manager.exe");
        Assert.True(ok.Ok, ok.Error);
        Assert.Contains("--audit", backend.LastArgs, StringComparison.Ordinal);
        Assert.Contains("--tls", backend.LastArgs, StringComparison.Ordinal);
        Assert.Contains("--tls-audit", backend.LastArgs, StringComparison.Ordinal);
        Assert.Contains("--fail-on-warn", backend.LastArgs, StringComparison.Ordinal);
        Assert.Contains("--webhook \"https://hooks.example/ssl\"", backend.LastArgs, StringComparison.Ordinal);
        Assert.True(service.Inspect().Exists);
        Assert.True(service.Remove().Ok);
        Assert.True(backend.Deleted);
    }

    [Fact]
    public void IisPatchServiceExportsImportsOfflineFeedAndMarksStaleCache()
    {
        Directory.CreateDirectory(_root);
        var cachePath = Path.Combine(_root, "cache-feed.json");
        var exportPath = Path.Combine(_root, "offline-export.json");

        var staleFeed = new IisPatchFeed
        {
            FetchedAt = DateTimeOffset.UtcNow.AddDays(-60),
            Items =
            [
                new IisPatchFeedItem
                {
                    Cve = "CVE-2026-900099",
                    Title = "Windows IIS Test Vulnerability",
                    Severity = "Critical",
                    CvssScore = "9.8",
                    Products =
                    [
                        new IisPatchFeedProduct
                        {
                            Product = "Windows 11",
                            Fixes = [new IisPatchFixedBuild { Version = "10.0.26200.99999", Kb = "KB5999999" }]
                        }
                    ]
                }
            ]
        };

        File.WriteAllText(exportPath, System.Text.Json.JsonSerializer.Serialize(staleFeed));
        var svc = new IisPatchService(new MsrcPatchFeedClient(), cachePath);
        var imported = svc.ImportFeed(exportPath);
        Assert.Equal(1, imported);
        Assert.True(svc.IsFeedStale);

        var env = new IisPatchEnvironment { Build = 26200, Ubr = 10000, IisInstalled = true, InstallationType = "Client" };
        var res = svc.Check(env);
        Assert.Contains("older than 35 days", res.SourceText, StringComparison.OrdinalIgnoreCase);

        var roundTrip = Path.Combine(_root, "out-feed.json");
        svc.ExportFeed(roundTrip);
        Assert.True(File.Exists(roundTrip));
    }

    [Fact]
    public void HttpSysNativeClientEncodesAndDecodesIpv4AndIpv6Endpoints()
    {
        Assert.True(HttpSysNativeClient.TryParseEndpoint("0.0.0.0:443", out var isIp4, out var ip4, out var host4, out var port4));
        Assert.True(isIp4);
        Assert.Equal(System.Net.IPAddress.Any, ip4);
        Assert.Equal("", host4);
        Assert.Equal(443, port4);

        Assert.True(HttpSysNativeClient.TryParseEndpoint("[::]:8443", out var isIp6, out var ip6, out _, out var port6));
        Assert.True(isIp6);
        Assert.Equal(System.Net.IPAddress.IPv6Any, ip6);
        Assert.Equal(8443, port6);

        Assert.True(HttpSysNativeClient.TryParseEndpoint("shop.example.com:443", out var isIpHost, out var hostIp, out var hostName, out var hostPort));
        Assert.False(isIpHost);
        Assert.Null(hostIp);
        Assert.Equal("shop.example.com", hostName);
        Assert.Equal(443, hostPort);

        Assert.False(HttpSysNativeClient.TryParseEndpoint("ccs:443", out _, out _, out _, out _));

        var v4Bytes = HttpSysNativeClient.EncodeSockAddr(System.Net.IPAddress.Parse("10.20.30.40"), 8443);
        Assert.Equal("10.20.30.40:8443", HttpSysNativeClient.DecodeSockAddrEndpoint(v4Bytes, out var decodedV4Port));
        Assert.Equal(8443, decodedV4Port);

        var v6Bytes = HttpSysNativeClient.EncodeSockAddr(System.Net.IPAddress.Parse("2001:db8::1"), 443);
        Assert.Equal("[2001:db8::1]:443", HttpSysNativeClient.DecodeSockAddrEndpoint(v6Bytes, out var decodedV6Port));
        Assert.Equal(443, decodedV6Port);
    }

    [Fact]
    public void ExternalReachabilityServiceMatchesFirewallPortSpecs()
    {
        Assert.True(ExternalReachabilityService.PortListMatches("*", 443));
        Assert.True(ExternalReachabilityService.PortListMatches("", 443));
        Assert.True(ExternalReachabilityService.PortListMatches("80, 443, 8443", 443));
        Assert.True(ExternalReachabilityService.PortListMatches("440-450", 443));
        Assert.False(ExternalReachabilityService.PortListMatches("80,8080", 443));
        Assert.False(ExternalReachabilityService.PortListMatches("9000-9010", 443));
    }

    [Fact]
    public void AcmeClientServiceComputesThumbprintJwsAndWritesCleansChallengeFile()
    {
        Directory.CreateDirectory(_root);
        using var ecdsa = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        var pub = ecdsa.ExportParameters(false);

        var keyAuth = AcmeClientService.ComputeHttp01KeyAuthorization("tok_123-ABC", pub);
        Assert.StartsWith("tok_123-ABC.", keyAuth, StringComparison.Ordinal);

        Assert.Throws<ArgumentException>(() => AcmeClientService.ResolveWellKnownChallengePath(_root, @"..\evil"));

        var written = AcmeClientService.WriteHttp01ChallengeFile(_root, "tok_123-ABC", keyAuth);
        Assert.True(File.Exists(written.ChallengeFilePath));
        Assert.Equal(keyAuth, File.ReadAllText(written.ChallengeFilePath));
        AcmeClientService.CleanupHttp01ChallengeFile(written.ChallengeFilePath);
        Assert.False(File.Exists(written.ChallengeFilePath));

        var jwsJson = AcmeClientService.CreateJwsBody("{\"alg\":\"ES256\"}", "{\"termsOfServiceAgreed\":true}", ecdsa);
        using var jwsDoc = System.Text.Json.JsonDocument.Parse(jwsJson);
        var prot = jwsDoc.RootElement.GetProperty("protected").GetString()!;
        var pay = jwsDoc.RootElement.GetProperty("payload").GetString()!;
        var sigB64 = jwsDoc.RootElement.GetProperty("signature").GetString()!;
        var sigBytes = Convert.FromBase64String(sigB64.Replace('-', '+').Replace('_', '/') + new string('=', (4 - sigB64.Length % 4) % 4));
        Assert.True(ecdsa.VerifyData(
            System.Text.Encoding.ASCII.GetBytes($"{prot}.{pay}"),
            sigBytes,
            System.Security.Cryptography.HashAlgorithmName.SHA256,
            System.Security.Cryptography.DSASignatureFormat.IeeeP1363FixedFieldConcatenation));

        using var rsa = System.Security.Cryptography.RSA.Create(2048);
        var csrDer = AcmeClientService.BuildCsrDer(["app.example.com", "www.example.com"], rsa);
        Assert.True(csrDer.Length > 100);
    }

    [Fact]
    public void FarmInventoryServiceBuildsDriftPlanAndResolvesCcsUncPaths()
    {
        List<FarmBindingRow> rows =
        [
            new FarmBindingRow
            {
                ServerName = "WEB01",
                SiteName = "Shop",
                BindingInformation = "*:443:shop.example.com",
                HostName = "shop.example.com",
                SslMode = "SNI",
                CertificateThumbprint = "AAAA1111",
                CertificateExpiry = "2027-06-01",
                CertificateStatus = "Present",
                Consistency = "DRIFT: 2 different thumbprint/mode configurations across farm"
            },
            new FarmBindingRow
            {
                ServerName = "WEB02",
                SiteName = "Shop",
                BindingInformation = "*:443:shop.example.com",
                HostName = "shop.example.com",
                SslMode = "SNI",
                CertificateThumbprint = "BBBB2222",
                CertificateExpiry = "2025-01-01",
                CertificateStatus = "Expired",
                Consistency = "DRIFT: 2 different thumbprint/mode configurations across farm"
            }
        ];

        var plan = FarmInventoryService.BuildDriftRemediationPlan(rows);
        var target = Assert.Single(plan);
        Assert.Equal("WEB02", target.TargetServer);
        Assert.Equal("AAAA1111", target.SourceThumbprint);
        Assert.False(target.IsCcsGroup);

        Assert.Equal(@"\\WEB02\D$\CertStore", FarmInventoryService.ResolveServerCcsUncPath("WEB02", @"D:\CertStore"));
        Assert.Equal(@"\\nas01\certs", FarmInventoryService.ResolveServerCcsUncPath("WEB02", @"\\nas01\certs"));
    }

    [Fact]
    public void ScheduledTaskServiceIncludesRenewAcmeFlagWhenEnabled()
    {
        var args = ScheduledTaskService.BuildAuditArguments(new ScheduledAuditConfig(
            Enabled: true,
            Daily: true,
            Hour: 6,
            Minute: 30,
            IncludeTlsProbe: true,
            IncludeTlsAudit: false,
            FailOnWarning: true,
            WebhookUrl: "",
            AutoRenewAcme: true));

        Assert.Contains("--audit", args, StringComparison.Ordinal);
        Assert.Contains("--renew-acme", args, StringComparison.Ordinal);
        Assert.Contains("--tls", args, StringComparison.Ordinal);
        Assert.Contains("--fail-on-warn", args, StringComparison.Ordinal);
    }

    [Fact]
    public void AcmeClientServicePersistsAndIdentifiesDueManagedEntries()
    {
        Directory.CreateDirectory(_root);
        var registryPath = Path.Combine(_root, "acme-managed.json");
        var now = new DateTimeOffset(2026, 6, 1, 0, 0, 0, TimeSpan.Zero);

        var dueSoon = new AcmeManagedEntry(
            SiteName: "Shop",
            SiteId: 1,
            BindingInformation: "*:443:shop.example.com",
            Domains: ["shop.example.com"],
            SitePhysicalPath: @"C:\inetpub\shop",
            Email: "ops@example.com",
            UseStaging: false,
            LastThumbprint: "AAAA1111",
            ExpiresUtc: now.AddDays(10),
            LastRenewedUtc: now.AddDays(-80));

        var healthy = new AcmeManagedEntry(
            SiteName: "Portal",
            SiteId: 2,
            BindingInformation: "*:443:portal.example.com",
            Domains: ["portal.example.com"],
            SitePhysicalPath: @"C:\inetpub\portal",
            Email: "ops@example.com",
            UseStaging: false,
            LastThumbprint: "BBBB2222",
            ExpiresUtc: now.AddDays(75),
            LastRenewedUtc: now.AddDays(-15));

        AcmeClientService.SaveManagedEntry(dueSoon, registryPath);
        AcmeClientService.SaveManagedEntry(healthy, registryPath);

        var loaded = AcmeClientService.LoadManagedEntries(registryPath);
        Assert.Equal(2, loaded.Count);
        Assert.True(AcmeClientService.IsRenewalDue(loaded.Single(e => e.SiteId == 1), Array.Empty<BindingRecord>(), 30, now));
        Assert.False(AcmeClientService.IsRenewalDue(loaded.Single(e => e.SiteId == 2), Array.Empty<BindingRecord>(), 30, now));

        Assert.True(AcmeClientService.RemoveManagedEntry(dueSoon, registryPath));
        Assert.Single(AcmeClientService.LoadManagedEntries(registryPath));
    }

    [Fact]
    public void AcmeClientServiceBuildsEabJwsAndDns01TxtRecordValues()
    {
        using var ecdsa = System.Security.Cryptography.ECDsa.Create(System.Security.Cryptography.ECCurve.NamedCurves.nistP256);
        var pub = ecdsa.ExportParameters(false);

        var txt = AcmeClientService.ComputeDns01TxtValue("dns_token_01", pub);
        Assert.Equal(43, txt.Length); // SHA-256 base64url without padding is always 43 chars.

        var hmacKey = AcmeClientService.Base64UrlEncode(new byte[32]);
        var eab = (Dictionary<string, string>)AcmeClientService.CreateEabJwsObject(
            "https://acme.enterprise.local/new-account",
            "kid-123",
            hmacKey,
            pub);

        Assert.Contains("protected", eab.Keys);
        Assert.Contains("payload", eab.Keys);
        Assert.Contains("signature", eab.Keys);
    }

    [Fact]
    public void ScheduledTaskServiceParsesSavedArgumentsAndWebhookPayloadIncludesChatText()
    {
        var args = "--audit --tls --tls-audit --renew-acme --fail-on-warn --webhook \"https://hooks.slack.com/services/a/b\"";
        var parsed = ScheduledTaskService.ParseAuditArguments(args);
        Assert.True(parsed.IncludeTlsProbe);
        Assert.True(parsed.IncludeTlsAudit);
        Assert.True(parsed.AutoRenewAcme);
        Assert.True(parsed.FailOnWarning);
        Assert.Equal("https://hooks.slack.com/services/a/b", parsed.WebhookUrl);

        var payloadJson = System.Text.Json.JsonSerializer.Serialize(
            CliAuditRunner.BuildWebhookPayload("WEB01", 1, 2, 1, 0,
                [new HealthFinding { Severity = "Critical", Category = "Expired cert", Target = "Shop", Message = "Expired" }]));
        using var doc = System.Text.Json.JsonDocument.Parse(payloadJson);
        Assert.Contains("MICRO-ISS-Manager (WEB01)", doc.RootElement.GetProperty("text").GetString(), StringComparison.Ordinal);
        Assert.Equal(1, doc.RootElement.GetProperty("Critical").GetInt32());
        Assert.Equal(2, doc.RootElement.GetProperty("Warnings").GetInt32());
        Assert.True(CliAuditRunner.ShouldHandle(["--lab-reset"]));
    }

    [Fact]
    public async Task WindowsUpdatePatchInstallerCancelsCleanlyBetweenCandidatesAndBuildsCatalogUrl()
    {
        Assert.Equal(
            "https://www.catalog.update.microsoft.com/Search.aspx?q=KB5034123",
            WindowsUpdatePatchInstaller.BuildCatalogSearchUrl(["KB5034123", "KB5034999"]));

        using var cts = new CancellationTokenSource();
        var fakeSession = new CancellingFakeUpdateSession(cts);
        var installer = new WindowsUpdatePatchInstaller(fakeSession, () => true, (_, _, _, _, _) => { });

        var res = await installer.ScanAndInstallAsync(["KB5034123", "KB5034999"], forceAllPendingSecurityUpdates: false, cancellationToken: cts.Token);
        Assert.True(res.Ok);
        Assert.Equal(1, res.InstalledCount);
        Assert.Contains("Cancelled after installing 1 of 2", res.Summary, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void AppSettingsServiceExportsAndImportsZeroSecretProfileBundle()
    {
        Directory.CreateDirectory(_root);
        var settingsPath = Path.Combine(_root, "settings.json");
        var acmePath = Path.Combine(_root, "acme-managed.json");
        var zipPath = Path.Combine(_root, "server-profile.zip");

        AcmeClientService.SaveManagedEntry(new AcmeManagedEntry(
            "Shop", 1, "*:443:shop.example.com", ["shop.example.com"], @"C:\inetpub\shop",
            "ops@example.com", false, "AABB1122", DateTimeOffset.UtcNow.AddDays(60), DateTimeOffset.UtcNow), acmePath);

        var source = new AppSettings
        {
            RenewalWindowDays = 45,
            RemoteServers = "WEB01, WEB02",
            ShowWelcomeOnStartup = false,
            MinimizeToTrayMonitor = true
        };

        var exp = AppSettingsService.ExportProfileBundle(zipPath, source, acmePath);
        Assert.True(exp.Ok, exp.Message);
        Assert.True(File.Exists(zipPath));

        var importedAcme = Path.Combine(_root, "imported-acme.json");
        var importer = new AppSettingsService(settingsPath);
        var imp = importer.ImportProfileBundle(zipPath, importedAcme);
        Assert.True(imp.Ok, imp.Message);
        Assert.NotNull(imp.ImportedSettings);
        Assert.Equal(45, imp.ImportedSettings!.RenewalWindowDays);
        Assert.False(imp.ImportedSettings.ShowWelcomeOnStartup);
        Assert.True(imp.ImportedSettings.MinimizeToTrayMonitor);
        Assert.Equal(1, imp.AcmeCount);
        Assert.Single(AcmeClientService.LoadManagedEntries(importedAcme));
    }

    [Fact]
    public void AcmeClientServiceFindExistingValidMachineCertHandlesMissingDomainSafely()
    {
        var hit = AcmeClientService.FindExistingValidMachineCert([$"nonexistent-{Guid.NewGuid():N}.invalid"]);
        Assert.False(hit.Found);
    }

    [Fact]
    public void AppSettingsServiceConfiguresCorporateProxyAndAcmeEmailUpdate()
    {
        Directory.CreateDirectory(_root);
        var acmePath = Path.Combine(_root, "acme-managed.json");
        AcmeClientService.SaveManagedEntry(new AcmeManagedEntry(
            "Shop", 1, "*:443:shop.example.com", ["shop.example.com"], @"C:\inetpub\shop",
            "old@example.com", true, "AABB", DateTimeOffset.UtcNow.AddDays(10), DateTimeOffset.UtcNow), acmePath);

        Assert.Equal(1, AcmeClientService.UpdateManagedEmail("new@example.com", acmePath));
        Assert.Equal("new@example.com", Assert.Single(AcmeClientService.LoadManagedEntries(acmePath)).Email);

        var prodKeyPath = AcmeClientService.GetAccountKeyPath(false);
        Assert.EndsWith("acme-prod-es256.key", prodKeyPath, StringComparison.OrdinalIgnoreCase);

        using var handler = AppSettingsService.CreateHttpHandler(new AppSettings
        {
            OutboundProxyUrl = "http://proxy.corp.local:8080",
            UseDefaultProxyCredentials = true
        });
        Assert.NotNull(handler.Proxy);
        Assert.True(handler.UseDefaultCredentials);
    }

    [Fact]
    public void PdfReportServiceBuildsValidMultiPagePdfWithFixInstructions()
    {
        List<BindingRecord> bindings =
        [
            new BindingRecord
            {
                SiteName = "PublicStore",
                SiteId = 1,
                BindingInformation = "*:443:shop.example.com",
                Protocol = "https",
                HostName = "shop.example.com",
                SslFlags = 1,
                CertificateThumbprint = "AA11BB22CC33DD44EE55FF667788990011223344",
                CertificateSubject = "CN=shop.example.com",
                CertificateExpiry = "2026-12-31",
                CertificateStatus = "Expiring Soon",
                LiveTls = "Mismatch: served expired fallback cert"
            },
            new BindingRecord
            {
                SiteName = "Intranet",
                SiteId = 2,
                BindingInformation = "*:443:intranet.corp.local",
                Protocol = "https",
                HostName = "intranet.corp.local",
                SslFlags = 1,
                CertificateThumbprint = "11223344556677889900AABBCCDDEEFF00112233",
                CertificateSubject = "CN=intranet.corp.local",
                CertificateExpiry = "2027-06-25",
                CertificateStatus = "OK",
                LiveTls = "Matched assigned cert"
            }
        ];

        List<HealthFinding> findings =
        [
            new HealthFinding
            {
                Severity = "Critical",
                Category = "Missing certificate assignment",
                Target = "PublicStore (*:443:shop.example.com)",
                Message = "HTTPS binding on PublicStore has no valid matching certificate bound in HTTP.sys.",
                ActionKind = FindingActionKind.AssignCertificate,
                SiteName = "PublicStore",
                BindingInformation = "*:443:shop.example.com"
            },
            new HealthFinding
            {
                Severity = "Warning",
                Category = "Certificate expiring soon",
                Target = "PublicStore",
                Message = "Certificate expires in 6 days (renewal threshold 30 days).",
                ActionKind = FindingActionKind.InspectBinding,
                SiteName = "PublicStore",
                BindingInformation = "*:443:shop.example.com"
            },
            new HealthFinding
            {
                Severity = "Critical",
                Category = "Missing IIS security patch",
                Target = "IIS on this server",
                Message = "Critical IIS HTTP.sys security patch KB5034123 is missing.",
                ActionKind = FindingActionKind.OpenIisPatchCheck
            },
            new HealthFinding
            {
                Severity = "Warning",
                Category = "Plain HTTP exposure",
                Target = "PublicStore (*:80:shop.example.com)",
                Message = "Site serves plain HTTP on port 80 without redirecting to HTTPS.",
                ActionKind = FindingActionKind.OpenHttpCoverage,
                SiteName = "PublicStore"
            }
        ];

        var patchResult = new IisPatchCheckResult
        {
            WindowsText = "Windows Server 2022 (build 20348.2849)",
            IisInstalled = true,
            Headline = "1 critical IIS security patch missing (KB5034123).",
            Advice = "Install KB5034123 from Windows Update.",
            MissingCount = 1,
            SourceText = "Test fixture feed",
            Items =
            [
                new IisPatchVulnerability
                {
                    Cve = "CVE-2026-145705",
                    CvssDisplay = "9.8 Critical",
                    CvssScore = "9.8",
                    Severity = "Critical",
                    Title = "HTTP.sys Request Smuggling / RCE Fix",
                    StatusText = "Missing KB5034123",
                    FixText = "Install KB5034123 and reboot",
                    State = IisPatchState.MissingPatch,
                    Detail = "http.sys version below patched baseline"
                },
                new IisPatchVulnerability
                {
                    Cve = "CVE-2026-105519",
                    CvssDisplay = "7.5 High",
                    CvssScore = "7.5",
                    Severity = "Important",
                    Title = "IIS AppHost Security Hardening",
                    StatusText = "Patched",
                    FixText = "None",
                    State = IisPatchState.Patched,
                    Detail = "Installed in Win32_QuickFixEngineering"
                }
            ]
        };

        List<CisBenchmarkItem> cisItems =
        [
            new CisBenchmarkItem
            {
                Id = "2.1",
                Level = "L1",
                Control = "Require SSL for sensitive forms",
                Current = "Disabled",
                Target = "Enabled",
                Status = CisIisBenchmarkService.NotCompliant,
                Kind = CisBenchmarkKind.IisConfiguration,
                Guidance = "Enable requireSSL on forms authentication."
            }
        ];

        List<PlainHttpEndpointRow> coverage =
        [
            new PlainHttpEndpointRow
            {
                SiteName = "PublicStore",
                Endpoint = "http://shop.example.com/",
                HostName = "shop.example.com",
                Port = 80,
                SiteHasHttps = true,
                BindingInformation = "*:80:shop.example.com",
                LiveCheck = "Serves plain HTTP"
            }
        ];

        var snapshot = new ReportExportService.SnapshotInput(
            DateTime.Now,
            "WEB-PDF-TEST",
            bindings,
            [
                new SslMappingRow
                {
                    EndpointType = "SNI",
                    Endpoint = "shop.example.com:443",
                    IisBinding = "*:443:shop.example.com",
                    SslMode = "SNI",
                    StoreName = "My",
                    ServedCertificate = "CN=shop.example.com (AA11BB22)",
                    Status = "Matched"
                }
            ],
            [
                new CertificateHygieneRow
                {
                    Subject = "CN=shop.example.com",
                    Thumbprint = "AA11BB22",
                    NotAfter = "2026-12-31",
                    Usage = "In use (Expiring Soon)",
                    UsedBy = "PublicStore"
                }
            ],
            new CcsState { Availability = CcsAvailability.Disabled, Detail = "Disabled" },
            Array.Empty<CcsBindingResolution>(),
            Array.Empty<CcsCertificateFile>(),
            [
                new RenewalRow
                {
                    SiteName = "PublicStore",
                    BindingInformation = "*:443:shop.example.com",
                    HostName = "shop.example.com",
                    DaysLeft = "6",
                    Due = "Yes",
                    Verdict = "Expiring Soon"
                }
            ],
            findings.Select(f => $"[{f.Severity}] {f.Message}").ToList());

        var input = new PdfReportService.PdfReportInput(
            snapshot,
            findings,
            patchResult,
            cisItems,
            coverage,
            new ScheduledAuditStatus(false, false, "Not configured", "Never", "", ""),
            Array.Empty<AcmeManagedEntry>(),
            Array.Empty<JournalEntry>());

        var bytes = PdfReportService.BuildPdfBytes(input);
        var ascii = System.Text.Encoding.ASCII.GetString(bytes);

        Assert.StartsWith("%PDF-1.4", ascii, StringComparison.Ordinal);
        Assert.Contains("%%EOF", ascii, StringComparison.Ordinal);
        Assert.Contains("/FlateDecode", ascii, StringComparison.Ordinal);
        Assert.Contains("/Type /Pages", ascii, StringComparison.Ordinal);
        Assert.Contains("/Count ", ascii, StringComparison.Ordinal);
        Assert.True(bytes.Length > 2000, $"Expected rich multi-page PDF payload, got {bytes.Length} bytes");

        Directory.CreateDirectory(_root);
        var pdfPath = Path.Combine(_root, "audit-report.pdf");
        PdfReportService.Export(pdfPath, input);
        Assert.True(File.Exists(pdfPath));
        Assert.Equal(bytes.Length, new FileInfo(pdfPath).Length);
    }

    private sealed class CancellingFakeUpdateSession : IWindowsUpdateSession
    {
        private readonly CancellationTokenSource _cts;
        public CancellingFakeUpdateSession(CancellationTokenSource cts) => _cts = cts;

        public IReadOnlyList<WindowsUpdateCandidate> SearchPendingUpdates() =>
        [
            new WindowsUpdateCandidate("IIS Update 1 (KB5034123)", ["5034123"], true, true, new object()),
            new WindowsUpdateCandidate("IIS Update 2 (KB5034999)", ["5034999"], true, true, new object())
        ];

        public (int ResultCode, bool RebootRequired, string Error) DownloadAndInstall(
            IReadOnlyList<WindowsUpdateCandidate> candidates,
            IProgress<string>? progress)
        {
            _cts.Cancel();
            return (2, true, "");
        }
    }

    public void Dispose()
    {
        if (Directory.Exists(_root))
            Directory.Delete(_root, recursive: true);
    }
}
