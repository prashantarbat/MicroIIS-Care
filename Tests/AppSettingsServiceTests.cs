using MicronIISSSLManager.Services;
using Xunit;

namespace MicronIISSSLManager.Tests;

public sealed class AppSettingsServiceTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), $"micron-settings-tests-{Guid.NewGuid():N}");
    private string SettingsPath => Path.Combine(_root, "settings.json");

    [Fact]
    public void InvalidSettingsAreReportedAndNotSilentlyOverwritten()
    {
        Directory.CreateDirectory(_root);
        const string invalidJson = "{ invalid";
        File.WriteAllText(SettingsPath, invalidJson);
        var service = new AppSettingsService(SettingsPath);

        var loaded = service.Load();
        var save = service.Save(new AppSettings());

        Assert.False(loaded.Succeeded);
        Assert.Contains(SettingsPath, loaded.Error, StringComparison.OrdinalIgnoreCase);
        Assert.False(save.Ok);
        Assert.Equal(invalidJson, File.ReadAllText(SettingsPath));
    }

    [Fact]
    public void ExplicitSettingsRepairKeepsACopyBeforeReplacingTheInvalidFile()
    {
        Directory.CreateDirectory(_root);
        const string invalidJson = "{ invalid";
        File.WriteAllText(SettingsPath, invalidJson);
        var service = new AppSettingsService(SettingsPath);

        var save = service.Save(new AppSettings { AcmeClientPath = @"C:\Tools\wacs.exe" }, replaceInvalidFile: true);

        Assert.True(save.Ok, save.Error);
        var loaded = service.Load();
        Assert.True(loaded.Succeeded, loaded.Error);
        Assert.Equal(@"C:\Tools\wacs.exe", loaded.Settings.AcmeClientPath);
        var preserved = Directory.GetFiles(_root, "settings.json.corrupt-*.bak");
        Assert.Single(preserved);
        Assert.Equal(invalidJson, File.ReadAllText(preserved[0]));
    }

    [Fact]
    public void EasyModeDefaultsToTrueAndPersistsWhenToggled()
    {
        Directory.CreateDirectory(_root);
        var service = new AppSettingsService(SettingsPath);

        Assert.True(service.Load().Settings.EasyMode);
        var save = service.Save(new AppSettings { EasyMode = false });
        Assert.True(save.Ok, save.Error);
        Assert.False(service.Load().Settings.EasyMode);
    }

    public void Dispose()
    {
        if (Directory.Exists(_root))
            Directory.Delete(_root, recursive: true);
    }
}
