using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;
using Xunit;

namespace MicronIISSSLManager.Tests;

public sealed class IisPatchServiceTests
{
    private static IisPatchEnvironment Env(
        int build,
        int ubr,
        bool iisInstalled = true,
        bool restartPending = false,
        string installationType = "Client",
        Version[]? systemWeb = null,
        params string[] kbs) =>
        new()
        {
            ProductName = "Test Windows",
            DisplayVersion = "25H2",
            InstallationType = installationType,
            Build = build,
            Ubr = ubr,
            IisInstalled = iisInstalled,
            RestartPending = restartPending,
            SystemWebVersions = systemWeb ?? new[] { new Version(4, 8, 9366, 0) },
            InstalledKbNumbers = kbs
        };

    private static IisPatchVulnerability Find(IisPatchCheckResult result, string cve) =>
        Assert.Single(result.Items, item => item.Cve == cve);

    [Fact]
    public void FullyUpdatedWindows11MachineIsPatched()
    {
        var result = new IisPatchService().Check(Env(26200, 10251));

        Assert.Equal(3, result.Items.Count);
        Assert.All(result.Items, item => Assert.Equal(IisPatchState.Patched, item.State));
        Assert.Equal("8.1 (Critical)", Find(result, "CVE-2026-105519").CvssDisplay);
        Assert.Equal("7.5 (Important)", Find(result, "CVE-2026-145705").CvssDisplay);
        Assert.Equal("9.8 (Critical)", Find(result, "CVE-2026-142748").CvssDisplay);
        Assert.Equal(0, result.MissingCount);
        Assert.False(result.NeedsPatch);
        Assert.False(result.NeedsRestart);
        Assert.Contains("All known IIS security fixes", result.Headline, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void December8LevelLeavesTheIisFixMissing()
    {
        var result = new IisPatchService().Check(Env(26200, 10248));

        Assert.Equal(IisPatchState.MissingPatch, Find(result, "CVE-2026-105519").State);
        Assert.Equal(IisPatchState.Patched, Find(result, "CVE-2026-145705").State);
        Assert.Equal(IisPatchState.Patched, Find(result, "CVE-2026-142748").State);
        Assert.Equal(1, result.MissingCount);
        Assert.True(result.NeedsPatch);
        Assert.Contains("KB5143579", Find(result, "CVE-2026-105519").FixText);
    }

    [Fact]
    public void OldHttpSysBuildLeavesOnlyHttpSysMissing()
    {
        var result = new IisPatchService().Check(Env(26200, 10200));

        Assert.Equal(IisPatchState.MissingPatch, Find(result, "CVE-2026-105519").State);
        Assert.Equal(IisPatchState.MissingPatch, Find(result, "CVE-2026-145705").State);
        Assert.Equal(IisPatchState.Patched, Find(result, "CVE-2026-142748").State);
        Assert.Equal(2, result.MissingCount);
        Assert.Contains("KB5135566", Find(result, "CVE-2026-145705").FixText);
    }

    [Fact]
    public void OldSystemWebFilesMakeAspNetVulnerableEvenWithWindowsPatched()
    {
        var result = new IisPatchService().Check(Env(26200, 10251,
            systemWeb: new[] { new Version(4, 8, 4500, 0), new Version(2, 0, 50727, 8990) }));

        var aspNet = Find(result, "CVE-2026-142748");
        Assert.Equal(IisPatchState.MissingPatch, aspNet.State);
        Assert.Contains("4.8.4500.0", aspNet.Detail);
        Assert.Contains("2.0.50727.8990", aspNet.Detail);
        Assert.Contains("KB5137282", aspNet.FixText);
        Assert.Equal(IisPatchState.Patched, Find(result, "CVE-2026-105519").State);
        Assert.Equal(1, result.MissingCount);
    }

    [Fact]
    public void AspNetOlderThan48NeedsThe462To472Fix()
    {
        var old = new IisPatchService().Check(Env(26200, 10251, systemWeb: new[] { new Version(4, 7, 3052, 0) }));
        Assert.Equal(IisPatchState.MissingPatch, Find(old, "CVE-2026-142748").State);

        var fixedMachine = new IisPatchService().Check(Env(26200, 10251, systemWeb: new[] { new Version(4, 7, 4152, 0) }));
        Assert.Equal(IisPatchState.Patched, Find(fixedMachine, "CVE-2026-142748").State);
    }

    [Fact]
    public void Server2025UsesItsOwnLongerBuildNumbers()
    {
        var missing = new IisPatchService().Check(Env(26100, 10251, installationType: "Server"));
        Assert.Equal(IisPatchState.MissingPatch, Find(missing, "CVE-2026-105519").State);
        Assert.Contains("34034", Find(missing, "CVE-2026-105519").Detail);
        Assert.Contains("KB5143580", Find(missing, "CVE-2026-105519").FixText);

        var patched = new IisPatchService().Check(Env(26100, 34034, installationType: "Server"));
        Assert.Equal(0, patched.MissingCount);
        Assert.All(patched.Items, item => Assert.Equal(IisPatchState.Patched, item.State));
    }

    [Fact]
    public void HotpatchCountsAsPatchedBelowTheStandardBuild()
    {
        var result = new IisPatchService().Check(Env(26200, 10187, kbs: "KB5143587"));

        Assert.All(result.Items, item => Assert.Equal(IisPatchState.Patched, item.State));
        Assert.Equal(0, result.MissingCount);
    }

    [Fact]
    public void WindowsVersionsWithoutAFixAreReportedPlainly()
    {
        var result = new IisPatchService().Check(Env(9600, 20000));

        Assert.All(result.Items, item => Assert.Equal(IisPatchState.NoFixListed, item.State));
        Assert.Equal(3, result.NoFixCount);
        Assert.Equal(0, result.MissingCount);
        Assert.False(result.NeedsPatch);
        Assert.Contains("no fix", result.Headline, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void MissingIisGivesNoFindingEvenWhenWindowsIsBehind()
    {
        var result = new IisPatchService().Check(Env(9600, 100, iisInstalled: false));

        Assert.False(result.IisInstalled);
        Assert.All(result.Items, item => Assert.Equal(IisPatchState.NotInstalled, item.State));
        Assert.Equal(0, result.MissingCount);
        Assert.False(result.NeedsPatch);
        Assert.Contains("IIS is not installed", result.Headline, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void MissingAspNetIsNotAFindingWhenSystemWebIsAbsent()
    {
        var result = new IisPatchService().Check(Env(26200, 10251, systemWeb: Array.Empty<Version>()));

        Assert.Equal(IisPatchState.NotInstalled, Find(result, "CVE-2026-142748").State);
        Assert.Equal(IisPatchState.Patched, Find(result, "CVE-2026-105519").State);
        Assert.Equal(0, result.MissingCount);
    }

    [Fact]
    public void PendingRestartAfterPatchingIsReportedAsRestartNeeded()
    {
        var result = new IisPatchService().Check(Env(26200, 10251, restartPending: true));

        Assert.True(result.RestartPending);
        Assert.True(result.NeedsRestart);
        Assert.False(result.NeedsPatch);
        Assert.Contains("Restart", result.Headline, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void CurrentMachineReadDoesNotThrowAndReturnsKnownValues()
    {
        var env = IisPatchService.ReadEnvironment();

        Assert.True(env.Build > 0);
        var result = new IisPatchService().Check(env);
        Assert.Equal(3, result.Items.Count);
    }
}
