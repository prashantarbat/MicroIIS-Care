using Microsoft.Win32;

namespace MicronIISSSLManager.Services;

public enum IisInstallationStatus
{
    Installed,
    NotInstalled,
    Unknown
}

public sealed record IisInstallationCheck(IisInstallationStatus Status, string Detail);

public static class IisInstallationService
{
    private const string IisSetupRegistryPath = @"SOFTWARE\Microsoft\InetStp";

    public static IisInstallationCheck Check()
    {
        bool setupKeyExists;
        try
        {
            var view = Environment.Is64BitOperatingSystem ? RegistryView.Registry64 : RegistryView.Default;
            using var registry = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            using var setupKey = registry.OpenSubKey(IisSetupRegistryPath, writable: false);
            setupKeyExists = setupKey is not null;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            return new IisInstallationCheck(
                IisInstallationStatus.Unknown,
                $"IIS installation could not be checked in the Windows registry: {ex.Message}");
        }

        var windowsDirectory = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (string.IsNullOrWhiteSpace(windowsDirectory))
        {
            return new IisInstallationCheck(
                IisInstallationStatus.Unknown,
                "The Windows installation directory could not be determined.");
        }

        var systemDirectory = Environment.Is64BitOperatingSystem && !Environment.Is64BitProcess
            ? Path.Combine(windowsDirectory, "Sysnative")
            : Path.Combine(windowsDirectory, "System32");
        var configPath = Path.Combine(systemDirectory, "inetsrv", "config", "applicationHost.config");
        var configExists = File.Exists(configPath);
        var status = Classify(setupKeyExists, configExists);

        return status switch
        {
            IisInstallationStatus.Installed => new IisInstallationCheck(
                status,
                "IIS Web Server installation data and applicationHost.config were found."),
            IisInstallationStatus.NotInstalled => new IisInstallationCheck(
                status,
                "The IIS Web Server role was not detected."),
            _ => new IisInstallationCheck(
                status,
                setupKeyExists
                    ? "IIS setup information exists, but applicationHost.config could not be found. The installation may be incomplete or inaccessible."
                    : "applicationHost.config exists, but IIS setup information was not found. The installation could not be confirmed.")
        };
    }

    public static IisInstallationStatus Classify(bool setupKeyExists, bool configExists) =>
        (setupKeyExists, configExists) switch
        {
            (true, true) => IisInstallationStatus.Installed,
            (false, false) => IisInstallationStatus.NotInstalled,
            _ => IisInstallationStatus.Unknown
        };
}
