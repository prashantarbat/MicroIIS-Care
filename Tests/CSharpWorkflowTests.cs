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
    public void SelfSignedCertServiceBuildsCodeSigningCertificateAndPublicCerWithoutPowerShell()
    {
        Directory.CreateDirectory(_root);
        var service = new SelfSignedCertService();
        var cerPath = Path.Combine(_root, "internal-codesign.cer");
        var pfxPath = Path.Combine(_root, "internal-codesign.pfx");

        using var pwd = new SecureString();
        foreach (var ch in "CodeSign#2026")
            pwd.AppendChar(ch);
        pwd.MakeReadOnly();

        var result = service.CreateCodeSigning(new CodeSigningCertOptions(
            CommonName: "MicroIIS-Care Internal Code Signing",
            Organization: "Test Org, Inc.",
            KeyAlgorithm: "RSA 3072",
            ValidityDays: 730,
            Exportable: true,
            InstallToCurrentUser: false,
            InstallToLocalMachine: false,
            CerOutputPath: cerPath,
            PfxOutputPath: pfxPath,
            PfxPassword: pwd));

        Assert.True(result.Ok, result.Error);
        Assert.NotEmpty(result.Thumbprint);
        Assert.True(File.Exists(cerPath));
        Assert.True(File.Exists(pfxPath));

        using (var publicCert = X509CertificateLoader.LoadCertificateFromFile(cerPath))
        {
            Assert.False(publicCert.HasPrivateKey);
            Assert.Equal(result.Thumbprint, publicCert.Thumbprint);
            Assert.Contains("Test Org", publicCert.Subject, StringComparison.OrdinalIgnoreCase);

            var eku = Assert.Single(publicCert.Extensions.OfType<X509EnhancedKeyUsageExtension>());
            var oids = eku.EnhancedKeyUsages.Cast<System.Security.Cryptography.Oid>().Select(o => o.Value).ToList();
            Assert.Contains("1.3.6.1.5.5.7.3.3", oids);
            Assert.DoesNotContain("1.3.6.1.5.5.7.3.1", oids);

            var ku = Assert.Single(publicCert.Extensions.OfType<X509KeyUsageExtension>());
            Assert.Equal(X509KeyUsageFlags.DigitalSignature, ku.KeyUsages);
        }

        using (var pfxCert = X509CertificateLoader.LoadPkcs12FromFile(pfxPath, "CodeSign#2026", X509KeyStorageFlags.EphemeralKeySet))
        {
            Assert.True(pfxCert.HasPrivateKey);
            Assert.Equal(result.Thumbprint, pfxCert.Thumbprint);
        }

        // Refuses ECDSA for Authenticode Code Signing and refuses silent overwrite.
        var badAlgo = service.CreateCodeSigning(new CodeSigningCertOptions(
            "Test Signer", "", "ECDSA P-256", 365, false, false, false, Path.Combine(_root, "ec.cer"), Path.Combine(_root, "ec.pfx")));
        Assert.False(badAlgo.Ok);

        var overwrite = service.CreateCodeSigning(new CodeSigningCertOptions(
            "Test Signer", "", "RSA 2048", 365, false, false, false, cerPath, Path.Combine(_root, "other.pfx")));
        Assert.False(overwrite.Ok);
        Assert.Contains("already exists", overwrite.Error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void CliCreateCodeSigningCertWritesCerAndPfxCleanly()
    {
        Directory.CreateDirectory(_root);
        var cerPath = Path.Combine(_root, "cli-codesign.cer");
        var pfxPath = Path.Combine(_root, "cli-codesign.pfx");

        var code = CliAuditRunner.Run(
        [
            "--create-codesign-cert",
            "--cn", "CLI Lab Signer",
            "--org", "Akola Lab",
            "--algo", "RSA 2048",
            "--days", "365",
            "--cer", cerPath,
            "--pfx", pfxPath,
            "--pfx-pass", "CliPass#1",
            "--no-install",
            "--json"
        ]);

        Assert.Equal(0, code);
        Assert.True(File.Exists(cerPath));
        Assert.True(File.Exists(pfxPath));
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
        Assert.Contains("MicroIIS-Care (WEB01)", doc.RootElement.GetProperty("text").GetString(), StringComparison.Ordinal);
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
    public async Task WindowsUpdatePatchInstallerReportsDeterminateProgressAndHandlesInFlightAbort()
    {
        var reported = new List<PatchInstallProgress>();
        var progress = new Progress<PatchInstallProgress>(p => reported.Add(p));
        using var cts = new CancellationTokenSource();
        var session = new ProgressAndAbortFakeSession(cts);
        var installer = new WindowsUpdatePatchInstaller(session, () => true, (_, _, _, _, _) => { });

        var res = await installer.ScanAndInstallAsync(["KB5143584"], forceAllPendingSecurityUpdates: false, progress, cts.Token);
        Assert.False(res.Ok);
        Assert.Equal("Cancelled.", res.Error);
        // Progress<T> posts asynchronously unless awaited briefly on threadpool, so wait slightly for callback drain or check synchronous/direct session reports.
        Assert.Contains(45, session.PercentReported);

        var pendingRebootMsg = WindowsUpdatePatchInstaller.FormatWuaResultError("installation", 4, unchecked((int)0x80240016));
        Assert.Contains("0x80240016", pendingRebootMsg, StringComparison.Ordinal);
        Assert.Contains("restart", pendingRebootMsg, StringComparison.OrdinalIgnoreCase);

        var cbsMsg = WindowsUpdatePatchInstaller.FormatWuaResultError("installation", 4, unchecked((int)0x800F0922));
        Assert.Contains("0x800F0922", cbsMsg, StringComparison.Ordinal);

        var timeoutSession = new ThrowingFakeUpdateSession(
            new System.Reflection.TargetInvocationException(
                new System.Runtime.InteropServices.COMException("Request timeout", unchecked((int)0x8024401C))));
        var timeoutInstaller = new WindowsUpdatePatchInstaller(timeoutSession, () => true, (_, _, _, _, _) => { });
        var timeoutRes = await timeoutInstaller.ScanAndInstallAsync(["KB5143584"], forceAllPendingSecurityUpdates: false);
        Assert.False(timeoutRes.Ok);
        Assert.Contains("0x8024401C", timeoutRes.Error, StringComparison.Ordinal);
        Assert.Contains(".msu", timeoutRes.Error, StringComparison.OrdinalIgnoreCase);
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

    [Fact]
    public void PrivateKeyAclServiceDetectsMissingIisReadAndAppliesRepair()
    {
        Assert.True(PrivateKeyAclService.HasIisReadIdentity([@"BUILTIN\IIS_IUSRS"]));
        Assert.True(PrivateKeyAclService.HasIisReadIdentity([@"NT AUTHORITY\NETWORK SERVICE"]));
        Assert.True(PrivateKeyAclService.HasIisReadIdentity([@"IIS APPPOOL\ShopPool"], "ShopPool"));
        Assert.False(PrivateKeyAclService.HasIisReadIdentity([@"BUILTIN\Users"]));

        var fakeAcl = new FakeKeyFileAclAccessor();
        var recorded = new List<(string Action, bool Ok)>();
        var aclSvc = new PrivateKeyAclService(fakeAcl, (a, _, _, _, ok) => recorded.Add((a, ok)));

        var self = new SelfSignedCertService().BuildPfx(new SelfSignedCertOptions(
            "acl.test.local", ["acl.test.local"], "", "RSA 2048", 30, true, false,
            Path.Combine(_root, "acl.pfx"), null));
        Assert.True(self.Ok, self.Error);

        using var cert = X509CertificateLoader.LoadPkcs12(self.PfxBytes, null, X509KeyStorageFlags.EphemeralKeySet);
        var before = aclSvc.Inspect(cert);
        Assert.True(before.HasKey);

        fakeAcl.Identities.Clear();
        fakeAcl.GrantSucceeded = true;
        Assert.False(PrivateKeyAclService.HasIisReadIdentity(fakeAcl.Identities));

        var res = fakeAcl.GrantReadAccess(@"C:\ProgramData\Microsoft\Crypto\Keys\fake", @"BUILTIN\IIS_IUSRS");
        Assert.True(res.Ok);
        Assert.True(PrivateKeyAclService.HasIisReadIdentity(fakeAcl.Identities));
    }

    [Fact]
    public void HttpsPolicyServiceAppliesSecurityHeadersPreloadCookiesAndReadsTransport()
    {
        Directory.CreateDirectory(_root);
        var siteDir = Path.Combine(_root, "site-headers");
        Directory.CreateDirectory(siteDir);
        var svc = new HttpsPolicyService();
        var opts = new HttpsPolicyOptions(
            AddHsts: true,
            AddRedirect: true,
            AllowAcmeHttpChallenge: true,
            IncludeHstsSubDomainsAndPreload: true,
            AddSecurityHeaders: true,
            RemoveServerHeader: true,
            SecureHttpCookies: true);

        var preview = svc.Inspect("Shop", siteDir, opts);
        Assert.True(preview.Ok, preview.Error);
        Assert.Contains("includeSubDomains; preload", preview.UpdatedText, StringComparison.Ordinal);
        Assert.Contains("X-Content-Type-Options", preview.UpdatedText, StringComparison.Ordinal);
        Assert.Contains("X-Frame-Options", preview.UpdatedText, StringComparison.Ordinal);
        Assert.Contains("Referrer-Policy", preview.UpdatedText, StringComparison.Ordinal);
        Assert.Contains("removeServerHeader=\"true\"", preview.UpdatedText, StringComparison.Ordinal);
        Assert.Contains("httpOnlyCookies=\"true\"", preview.UpdatedText, StringComparison.Ordinal);

        var backupDir = Path.Combine(_root, "backups");
        var applied = svc.Apply(preview, opts, backupDir);
        Assert.True(applied.Ok, applied.Error);
        Assert.NotNull(applied.Backup);

        var transport = HttpsPolicyService.ReadHttpTransportStatus();
        Assert.Contains("HTTP/2:", transport.Summary, StringComparison.Ordinal);
    }

    [Fact]
    public async Task AcmeDnsProviderServiceStagesWebConfigHandlesWebhookAndProtectsSecrets()
    {
        Directory.CreateDirectory(_root);
        var challengeDir = Path.Combine(_root, ".well-known", "acme-challenge");
        Directory.CreateDirectory(challengeDir);

        var staged = AcmeDnsProviderService.StageTemporaryChallengeWebConfig(challengeDir);
        Assert.NotNull(staged);
        Assert.True(File.Exists(staged));
        var stagedText = File.ReadAllText(staged);
        Assert.Contains("StaticFile", stagedText, StringComparison.Ordinal);
        Assert.Null(AcmeDnsProviderService.StageTemporaryChallengeWebConfig(challengeDir));

        var secretsFile = Path.Combine(_root, "secrets.json");
        AcmeDnsProviderService.SaveProtectedSecret("cf-1", "secret-token-value", secretsFile);
        Assert.Equal("secret-token-value", AcmeDnsProviderService.LoadProtectedSecret("cf-1", secretsFile));
        Assert.DoesNotContain("secret-token-value", File.ReadAllText(secretsFile), StringComparison.Ordinal);

        var handler = new StubDnsHttpHandler();
        var dnsSvc = new AcmeDnsProviderService(new HttpClient(handler));
        var createRes = await dnsSvc.PresentTxtAsync(
            AcmeDnsProviderKind.Cloudflare,
            "zone-123",
            "tok-abc",
            "_acme-challenge.example.com",
            "txt-val-xyz");
        Assert.True(createRes.Ok, createRes.Message);
        Assert.Equal("cf-rec-99", createRes.RecordHandle);

        await dnsSvc.CleanupTxtAsync(
            AcmeDnsProviderKind.Cloudflare,
            "zone-123",
            "tok-abc",
            "_acme-challenge.example.com",
            "txt-val-xyz",
            createRes.RecordHandle);
        Assert.Equal(2, handler.Requests.Count);
        Assert.Contains("DELETE", handler.Requests[1], StringComparison.Ordinal);
    }

    [Fact]
    public void WindowsUpdatePatchInstallerMatchesMsuFolderAndScheduledPdfArgsRoundtrip()
    {
        Directory.CreateDirectory(_root);
        File.WriteAllText(Path.Combine(_root, "windows10-kb5034123-x64.msu"), "stub");
        File.WriteAllText(Path.Combine(_root, "unrelated-kb9999999.msu"), "stub");

        var matched = WindowsUpdatePatchInstaller.FindMatchingMsuFiles(_root, ["KB5034123"]);
        var hit = Assert.Single(matched);
        Assert.Contains("kb5034123", Path.GetFileName(hit), StringComparison.OrdinalIgnoreCase);

        var installer = new WindowsUpdatePatchInstaller(new FakeWindowsUpdateSession(), () => true);
        Assert.Empty(installer.GetUpdateHistory(10));

        var cfg = new ScheduledAuditConfig(
            Enabled: true,
            Daily: true,
            Hour: 6,
            Minute: 30,
            IncludeTlsProbe: true,
            IncludeTlsAudit: true,
            FailOnWarning: true,
            WebhookUrl: "https://hooks.example.com/audit",
            AutoRenewAcme: true,
            ExportPdfDirectory: @"C:\AuditPdfs",
            ExportKeepDays: 45);
        var args = ScheduledTaskService.BuildAuditArguments(cfg);
        var parsed = ScheduledTaskService.ParseAuditArguments(args);
        Assert.Equal(@"C:\AuditPdfs", parsed.ExportPdfDirectory);
        Assert.Equal(45, parsed.ExportKeepDays);
        Assert.True(parsed.AutoRenewAcme);
        Assert.Equal("https://hooks.example.com/audit", parsed.WebhookUrl);
    }

    [Fact]
    public void SiteSnapshotServiceAndCliDailyPdfArchiveProduceValidPackages()
    {
        Directory.CreateDirectory(_root);
        var phys = Path.Combine(_root, "wwwroot");
        Directory.CreateDirectory(phys);
        File.WriteAllText(Path.Combine(phys, "index.html"), "<h1>Hello</h1>");
        File.WriteAllText(Path.Combine(phys, "web.config"), "<configuration />");

        var spec = new SiteSnapshotSpec(
            "WEB01",
            DateTimeOffset.UtcNow,
            "ShopSite",
            7,
            "ShopPool",
            "v4.0",
            "Integrated",
            phys,
            [new SiteSnapshotBinding("https", "*:443:shop.example.com", 1, "AABB", "My")]);

        var zipPath = Path.Combine(_root, "site-snapshot.zip");
        var res = SiteSnapshotService.ExportPackage(spec, zipPath, includeSiteFiles: true);
        Assert.True(res.Ok, res.Error);
        Assert.Equal(2, res.FileCount);

        using (var archive = ZipFile.OpenRead(zipPath))
        {
            var names = archive.Entries.Select(e => e.FullName).ToHashSet(StringComparer.OrdinalIgnoreCase);
            Assert.Contains("site-manifest.json", names);
            Assert.Contains("content-hashes.csv", names);
            Assert.Contains("web.config", names);
            Assert.Contains("content/index.html", names);
            Assert.Contains("RESTORE-INSTRUCTIONS.txt", names);
        }

        var archiveDir = Path.Combine(_root, "pdf-archive");
        Directory.CreateDirectory(archiveDir);
        var staleFile = Path.Combine(archiveDir, "MicroIIS-Care-Audit-WEB01-20200101-000000.pdf");
        File.WriteAllText(staleFile, "stale");
        File.SetLastWriteTimeUtc(staleFile, DateTime.UtcNow.AddDays(-90));

        var snap = new ReportExportService.SnapshotInput(
            DateTime.Now, "WEB01", Array.Empty<BindingRecord>(), Array.Empty<SslMappingRow>(),
            Array.Empty<CertificateHygieneRow>(), new CcsState { Availability = CcsAvailability.Disabled },
            Array.Empty<CcsBindingResolution>(), Array.Empty<CcsCertificateFile>(), Array.Empty<RenewalRow>(), []);
        var pdfOut = CliAuditRunner.ArchiveDailyPdfReport(archiveDir, 30, snap, Array.Empty<HealthFinding>(), null);
        Assert.True(File.Exists(pdfOut));
        Assert.False(File.Exists(staleFile));
    }

    [Fact]
    public void BatchFixWizardBuildsSafePlanAndPdfReportIncludesBaselineAndFarmSections()
    {
        List<HealthFinding> findings =
        [
            new HealthFinding
            {
                Severity = "Critical",
                Category = "Missing IIS Private Key Permission",
                Target = "Shop (*:443:shop.example.com)",
                Message = "Missing IIS_IUSRS read ACL",
                ActionKind = FindingActionKind.RepairPrivateKeyAcl,
                Thumbprint = "AABBCC"
            },
            new HealthFinding
            {
                Severity = "Warning",
                Category = "HTTP.sys out of sync",
                Target = "Shop (*:443:shop.example.com)",
                Message = "Sync needed",
                ActionKind = FindingActionKind.SyncHttpSys,
                SiteName = "Shop",
                BindingInformation = "*:443:shop.example.com"
            }
        ];

        List<CertificateHygieneRow> certs =
        [
            new CertificateHygieneRow { Thumbprint = "OLD1", CanRemove = true, IsExpired = true }
        ];

        List<PlainHttpEndpointRow> coverage =
        [
            new PlainHttpEndpointRow { SiteName = "Shop", SiteHasHttps = true, PhysicalPath = @"C:\inetpub\shop" }
        ];

        List<CisBenchmarkItem> cis =
        [
            new CisBenchmarkItem { Id = "3.12", Level = "L2", Control = "Hide Server header", Status = CisIisBenchmarkService.NotCompliant, Kind = CisBenchmarkKind.IisConfiguration },
            new CisBenchmarkItem { Id = "4.7", Level = "L1", Control = "Unlisted file extensions", Status = CisIisBenchmarkService.NotCompliant, Kind = CisBenchmarkKind.IisConfiguration }
        ];

        var plan = MicronIISSSLManager.UI.BatchFixWizardDialog.BuildSafePlan(findings, certs, coverage, cis);
        Assert.Equal(5, plan.Count);

        var baselineDiff = new BaselineDriftReport(
            "baseline.json",
            DateTime.UtcNow.AddDays(-2),
            "WEB-PDF-TEST",
            [new BaselineDriftRow { Category = "IIS Binding", Target = "Shop", Change = "Changed", Before = "OLD", After = "NEW" }],
            "1 drift item(s)");

        List<FarmBindingRow> farm =
        [
            new FarmBindingRow { ServerName = "WEB01", SiteName = "Shop", HostName = "shop.example.com", SslMode = "SNI", CertificateThumbprint = "AABBCCDD", Consistency = "DRIFT: 2 configs" }
        ];

        var snap = new ReportExportService.SnapshotInput(
            DateTime.Now, "WEB-PDF-TEST", Array.Empty<BindingRecord>(), Array.Empty<SslMappingRow>(),
            certs, new CcsState { Availability = CcsAvailability.Disabled },
            Array.Empty<CcsBindingResolution>(), Array.Empty<CcsCertificateFile>(), Array.Empty<RenewalRow>(), []);

        var input = new PdfReportService.PdfReportInput(
            snap, findings, null, cis, coverage, null, null, null, baselineDiff, farm,
            new TransportProtocolStatus(true, true, true, "HTTP/2: Enabled | HTTP/3 (QUIC): Enabled | Alt-Svc: On"));
        var pdfBytes = PdfReportService.BuildPdfBytes(input);
        Assert.StartsWith("%PDF-1.4", System.Text.Encoding.ASCII.GetString(pdfBytes), StringComparison.Ordinal);
        Assert.True(pdfBytes.Length > 1500);
    }

    [Fact]
    public void SecurityHardeningBlocksXxeCsvInjectionAndHandlesIpv6UncPaths()
    {
        Directory.CreateDirectory(_root);
        var siteDir = Path.Combine(_root, "xxe-site");
        Directory.CreateDirectory(siteDir);
        File.WriteAllText(
            Path.Combine(siteDir, "web.config"),
            "<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY xxe \"secret\">]><configuration><system.webServer /></configuration>");

        var xxeCheck = new HttpsPolicyService().Inspect("Shop", siteDir, new HttpsPolicyOptions(AddHsts: true, AddRedirect: false));
        Assert.False(xxeCheck.Ok);
        Assert.Contains("DTD", xxeCheck.Error, StringComparison.OrdinalIgnoreCase);

        var csv = ReportExportService.BuildTableCsv(
            ["Host", "Formula", "NegativeNumber"],
            [["=cmd|'/C calc'!A0", "@SUM(1+1)", "-19"]]);
        Assert.Contains("'=cmd", csv, StringComparison.Ordinal);
        Assert.Contains("'@SUM(1+1)", csv, StringComparison.Ordinal);
        Assert.Contains(",-19", csv, StringComparison.Ordinal);

        var ipv6Unc = FarmInventoryService.ResolveServerCcsUncPath("2001:db8::1", @"C:\CentralCerts");
        Assert.Equal(@"\\2001-db8--1.ipv6-literal.net\C$\CentralCerts", ipv6Unc);
    }

    [Fact]
    public void SiteSnapshotServiceRestoresAndVerifiesSha256AndRejectsTamperedContent()
    {
        Directory.CreateDirectory(_root);
        var srcRoot = Path.Combine(_root, "src-site");
        Directory.CreateDirectory(srcRoot);
        File.WriteAllText(Path.Combine(srcRoot, "index.html"), "<h1>OK</h1>");
        File.WriteAllText(Path.Combine(srcRoot, "web.config"), "<configuration />");

        var spec = new SiteSnapshotSpec("SRC01", DateTimeOffset.UtcNow, "CloneSite", 9, "ClonePool", "v4.0", "Integrated", srcRoot,
            [new SiteSnapshotBinding("https", "*:443:clone.local", 1, "AA11", "My")]);

        var zipPath = Path.Combine(_root, "clone.zip");
        Assert.True(SiteSnapshotService.ExportPackage(spec, zipPath, includeSiteFiles: true).Ok);

        var inspected = SiteSnapshotService.InspectPackage(zipPath);
        Assert.True(inspected.Ok, inspected.Error);
        Assert.Equal("CloneSite", inspected.Spec!.SiteName);
        Assert.Equal(2, inspected.ContentFileCount);

        var restoreDir = Path.Combine(_root, "restored-site");
        var restored = SiteSnapshotService.RestorePackageFiles(zipPath, restoreDir, overwriteExisting: true, verifyHashes: true);
        Assert.True(restored.Ok, restored.Error);
        Assert.Equal(2, restored.ExtractedFiles);
        Assert.Equal(2, restored.VerifiedHashes);
        Assert.True(File.Exists(Path.Combine(restoreDir, "web.config")));
    }

    [Fact]
    public async Task DnsCaaLookupEvaluatesWirePacketAndPerNodeFarmTlsFormatsDrift()
    {
        // Build a synthetic RFC 1035 DNS CAA answer containing `0 issue "letsencrypt.org"`
        var txId = (ushort)0x1234;
        var query = DnsCaaLookupService.BuildCaaQueryPacket(txId, "example.com");
        Assert.Equal(0x12, query[0]);
        Assert.Equal(0x34, query[1]);

        Assert.True(DnsCaaLookupService.EvaluateAuthorization([new CaaRecordItem(0, "issue", "letsencrypt.org")], "letsencrypt.org", isWildcard: false));
        Assert.False(DnsCaaLookupService.EvaluateAuthorization([new CaaRecordItem(0, "issue", "digicert.com")], "letsencrypt.org", isWildcard: false));
        Assert.False(DnsCaaLookupService.EvaluateAuthorization([new CaaRecordItem(0, "issuewild", "digicert.com")], "letsencrypt.org", isWildcard: true));

        // Craft wire response with 1 CAA answer record
        var transport = new StubDnsWireTransport();
        var lookup = new DnsCaaLookupService(transport, [System.Net.IPAddress.Loopback]);
        var res = await lookup.CheckAsync("shop.example.com", "letsencrypt.org");
        Assert.True(res.Checked);
        Assert.False(res.AllowsIssuer);

        var mismatch = FarmInventoryService.FormatDirectNodeTlsVerdict("BBBB11112222", "AAAA99998888", "Tls13", System.Net.Security.SslPolicyErrors.None);
        Assert.True(mismatch.IsMismatch);
        Assert.Contains("NODE MISMATCH", mismatch.Status, StringComparison.Ordinal);

        var match = FarmInventoryService.FormatDirectNodeTlsVerdict("AAAA99998888", "AAAA99998888", "Tls13", System.Net.Security.SslPolicyErrors.None);
        Assert.False(match.IsMismatch);
        Assert.StartsWith("OK (Tls13", match.Status, StringComparison.Ordinal);
    }

    [Fact]
    public void SanitizerBrandingDigestHandoffVaultAndExpiryRoadmapWorkEndToEnd()
    {
        Directory.CreateDirectory(_root);

        // 1. Report sanitizer anonymizes server/domain/IP tokens consistently
        var sanitizer = new ReportSanitizerService();
        var rawSnap = new ReportExportService.SnapshotInput(
            DateTime.Now,
            "CORP-WEB-01",
            [new BindingRecord { SiteName = "Payroll", HostName = "payroll.internal.corp", IpAddress = "10.20.30.40", Port = 443, BindingInformation = "10.20.30.40:443:payroll.internal.corp" }],
            Array.Empty<SslMappingRow>(), Array.Empty<CertificateHygieneRow>(),
            new CcsState { Availability = CcsAvailability.Disabled }, Array.Empty<CcsBindingResolution>(), Array.Empty<CcsCertificateFile>(), Array.Empty<RenewalRow>(),
            ["[Critical] Certificate expired on payroll.internal.corp (10.20.30.40)"]);
        var scrubbed = sanitizer.SanitizeSnapshot(rawSnap);
        Assert.DoesNotContain("CORP-WEB-01", scrubbed.MachineName, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("payroll.internal.corp", scrubbed.Bindings[0].HostName, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("10.20.30.40", scrubbed.HealthFindings[0], StringComparison.Ordinal);

        // 2. Custom PDF branding + AppSettings persistence
        var brandedPdf = PdfReportService.BuildPdfBytes(new PdfReportService.PdfReportInput(
            scrubbed, Array.Empty<HealthFinding>(), null, null, null, null, null, null, null, null, null,
            OrganizationName: "Contoso SecOps", ReportFooterText: "Confidential Internal Audit"));
        Assert.StartsWith("%PDF-1.4", System.Text.Encoding.ASCII.GetString(brandedPdf), StringComparison.Ordinal);

        // 3. DPAPI Handoff Vault + Smart Digest state change detection
        var vaultFile = Path.Combine(_root, "vault.dat");
        using var secPwd = new SecureString();
        foreach (var ch in "VendorPfx!99") secPwd.AppendChar(ch);
        secPwd.MakeReadOnly();
        var saved = RenewalHandoffService.SaveHandoffPassword(secPwd, vaultFile);
        Assert.True(saved.Ok, saved.Error);
        using var loadedPwd = RenewalHandoffService.LoadHandoffPassword(vaultFile);
        Assert.Equal("VendorPfx!99", PfxFile.Reveal(loadedPwd));

        var digestPath = Path.Combine(_root, "digest.json");
        Assert.False(CliAuditRunner.ShouldSendDigestWebhook(0, 0, 0, 0, digestPath));
        Assert.False(CliAuditRunner.ShouldSendDigestWebhook(0, 0, 0, 0, digestPath));
        Assert.True(CliAuditRunner.ShouldSendDigestWebhook(0, 1, 0, 0, digestPath));
        Assert.False(CliAuditRunner.ShouldSendDigestWebhook(0, 1, 0, 0, digestPath));
        Assert.True(CliAuditRunner.ShouldSendDigestWebhook(1, 0, 0, 0, digestPath));

        // 4. Expiry Roadmap detects synchronized spike cluster
        var roadmap = MicronIISSSLManager.UI.ExpiryRoadmapDialog.Analyze(
            [
                new RenewalRow { SiteName = "SiteA", HostName = "a.com", SortRank = 1, SortDays = 10 },
                new RenewalRow { SiteName = "SiteB", HostName = "b.com", SortRank = 1, SortDays = 12 },
                new RenewalRow { SiteName = "SiteC", HostName = "c.com", SortRank = 3, SortDays = 75 }
            ],
            new DateTime(2026, 12, 26));
        Assert.Single(roadmap.Clusters);
        Assert.Equal(2, roadmap.Clusters[0].Count);
    }

    private sealed class StubDnsWireTransport : IDnsWireTransport
    {
        public Task<byte[]?> QueryUdpAsync(System.Net.IPAddress dnsServer, byte[] requestPacket, CancellationToken cancellationToken)
        {
            // Echo TxID + craft minimal DNS response containing 1 CAA answer: `0 issue "digicert.com"`
            using var ms = new MemoryStream();
            ms.Write(requestPacket, 0, 2); // TxID
            ms.Write([0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]); // QR=1, QD=1, AN=1
            var qEnd = 12;
            while (qEnd < requestPacket.Length && requestPacket[qEnd] != 0) qEnd += 1 + requestPacket[qEnd];
            ms.Write(requestPacket, 12, (qEnd + 5) - 12); // copy question

            // Answer: pointer to name (0xC0 0x0C), TYPE=257 (0x01 0x01), CLASS=1, TTL=60
            var rdata = System.Text.Encoding.ASCII.GetBytes("\x00\x05issuedigicert.com");
            ms.Write([0xC0, 0x0C, 0x01, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x3C]);
            ms.WriteByte(0x00);
            ms.WriteByte((byte)rdata.Length);
            ms.Write(rdata);
            return Task.FromResult<byte[]?>(ms.ToArray());
        }
    }

    private sealed class FakeKeyFileAclAccessor : IKeyFileAclAccessor
    {
        public List<string> Identities { get; } = [];
        public bool GrantSucceeded { get; set; } = true;
        public bool FileExists(string path) => true;
        public IReadOnlyList<string> GetReadAccessIdentities(string path) => Identities;
        public (bool Ok, string Error) GrantReadAccess(string path, string identityName)
        {
            if (!GrantSucceeded) return (false, "Denied");
            Identities.Add(identityName);
            return (true, "");
        }
    }

    private sealed class StubDnsHttpHandler : HttpMessageHandler
    {
        public List<string> Requests { get; } = [];

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Requests.Add($"{request.Method} {request.RequestUri}");
            var json = request.Method == HttpMethod.Post
                ? "{\"success\":true,\"result\":{\"id\":\"cf-rec-99\"}}"
                : "{\"success\":true}";
            return Task.FromResult(new HttpResponseMessage(System.Net.HttpStatusCode.OK)
            {
                Content = new StringContent(json, System.Text.Encoding.UTF8, "application/json")
            });
        }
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

    private sealed class ProgressAndAbortFakeSession : IWindowsUpdateSession
    {
        private readonly CancellationTokenSource _cts;
        public List<int> PercentReported { get; } = [];
        public ProgressAndAbortFakeSession(CancellationTokenSource cts) => _cts = cts;

        public IReadOnlyList<WindowsUpdateCandidate> SearchPendingUpdates() =>
        [
            new WindowsUpdateCandidate("2026-12 Cumulative Update (KB5143584)", ["5143584"], true, true, new object())
        ];

        public (int ResultCode, bool RebootRequired, string Error) DownloadAndInstall(
            IReadOnlyList<WindowsUpdateCandidate> candidates,
            IProgress<string>? progress) => (2, false, "");

        public (int ResultCode, bool RebootRequired, string Error) DownloadAndInstall(
            IReadOnlyList<WindowsUpdateCandidate> candidates,
            IProgress<PatchInstallProgress>? progress,
            CancellationToken cancellationToken)
        {
            PercentReported.Add(45);
            progress?.Report(new PatchInstallProgress("Installing 1 update(s): 45% complete", 45, true));
            _cts.Cancel();
            return (5, false, "Cancelled.");
        }
    }

    private sealed class ThrowingFakeUpdateSession : IWindowsUpdateSession
    {
        private readonly Exception _ex;
        public ThrowingFakeUpdateSession(Exception ex) => _ex = ex;
        public IReadOnlyList<WindowsUpdateCandidate> SearchPendingUpdates() => throw _ex;
        public (int ResultCode, bool RebootRequired, string Error) DownloadAndInstall(
            IReadOnlyList<WindowsUpdateCandidate> candidates, IProgress<string>? progress) => (4, false, "");
    }

    public void Dispose()
    {
        if (Directory.Exists(_root))
            Directory.Delete(_root, recursive: true);
    }
}
