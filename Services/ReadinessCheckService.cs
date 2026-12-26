using System.Security.Principal;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

public sealed record ReadinessCheck(string Name, string Status, string Detail, string NextStep);

public sealed record ReadinessCheckReport(IReadOnlyList<ReadinessCheck> Checks)
{
    public int ReadyCount => Checks.Count(check => check.Status == "Ready");
    public int WarningCount => Checks.Count(check => check.Status == "Warning");
    public int FailedCount => Checks.Count(check => check.Status == "Failed");

    public string Summary =>
        $"{ReadyCount} ready, {WarningCount} warning(s), {FailedCount} failed.";
}

/// <summary>
/// Runs explicit, read-only readiness checks for the manager's IIS, CCS, backup, and
/// external ACME handoff dependencies. Write access is tested with a temporary file
/// that is deleted immediately.
/// </summary>
public sealed class ReadinessCheckService
{
    public ReadinessCheckReport Run(AppSettings settings)
    {
        var checks = new List<ReadinessCheck>
        {
            CheckAdministrator(),
            CheckIis(),
            CheckHttpSys(),
            CheckCcs(),
            CheckDirectory(
                "Backup folder",
                new BackupService(settings.BackupFolder).BackupFolder,
                "The folder is created automatically when the first backup is written."),
            CheckAcmeClient(settings.AcmeClientPath),
            CheckHandoff(settings.HandoffFolder)
        };

        return new ReadinessCheckReport(checks);
    }

    private static ReadinessCheck CheckAdministrator()
    {
        try
        {
            var principal = new WindowsPrincipal(WindowsIdentity.GetCurrent());
            return principal.IsInRole(WindowsBuiltInRole.Administrator)
                ? new ReadinessCheck("Administrator privileges", "Ready", "The manager is elevated.", "")
                : new ReadinessCheck(
                    "Administrator privileges",
                    "Warning",
                    "The manager is not elevated. Read-only inspection remains available, but IIS/CCS changes may be refused.",
                    "Use Relaunch as Administrator before making changes.");
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.Security.SecurityException)
        {
            return new ReadinessCheck(
                "Administrator privileges",
                "Warning",
                $"Elevation status could not be determined: {ex.Message}",
                "Confirm the current Windows account's privileges.");
        }
    }

    private static ReadinessCheck CheckIis()
    {
        var installation = IisInstallationService.Check();
        if (installation.Status == IisInstallationStatus.NotInstalled)
        {
            return new ReadinessCheck(
                "IIS HTTPS bindings",
                "Failed",
                installation.Detail,
                "Install the IIS Web Server role and IIS management components, then refresh MICRON.");
        }

        try
        {
            var count = new IisService().GetHttpsBindings().Count;
            if (installation.Status == IisInstallationStatus.Unknown)
            {
                return new ReadinessCheck(
                    "IIS HTTPS bindings",
                    "Warning",
                    $"{count} HTTPS binding(s) responded, but {installation.Detail}",
                    "Verify the IIS Web Server role and applicationHost.config access.");
            }

            return count > 0
                ? new ReadinessCheck("IIS HTTPS bindings", "Ready", $"{count} HTTPS binding(s) discovered.", "")
                : new ReadinessCheck(
                    "IIS HTTPS bindings",
                    "Warning",
                    "IIS responded, but no HTTPS bindings were found.",
                    "Add or select an HTTPS binding if certificate management is expected.");
        }
        catch (Exception ex)
        {
            return new ReadinessCheck(
                "IIS HTTPS bindings",
                "Failed",
                ex.Message,
                installation.Status == IisInstallationStatus.Unknown
                    ? $"IIS installation could not be confirmed. {installation.Detail} Check the IIS management components and access permissions."
                    : "Check the IIS role, IIS management components, and access permissions.");
        }
    }

    private static ReadinessCheck CheckHttpSys()
    {
        try
        {
            var discovery = new HttpSysService().GetSslMappings();
            if (!discovery.Succeeded)
            {
                return new ReadinessCheck(
                    "HTTP.sys mappings",
                    "Failed",
                    discovery.Error,
                    "Run the manager elevated and verify that netsh HTTP SSL queries are permitted.");
            }

            var detail = $"{discovery.Mappings.Count} mapping(s) read via {discovery.Source}.";
            if (discovery.Warnings.Count > 0)
                detail += $" {string.Join(" ", discovery.Warnings.Take(2))}";

            return discovery.Warnings.Count == 0
                ? new ReadinessCheck("HTTP.sys mappings", "Ready", detail, "")
                : new ReadinessCheck(
                    "HTTP.sys mappings",
                    "Warning",
                    detail,
                    "Review the mapping warnings; the inventory may be partial.");
        }
        catch (Exception ex)
        {
            return new ReadinessCheck("HTTP.sys mappings", "Failed", ex.Message, "Check netsh and HTTP.sys access.");
        }
    }

    private static ReadinessCheck CheckCcs()
    {
        try
        {
            var service = new CcsService();
            var state = service.ReadState();
            if (state.Availability != CcsAvailability.Enabled)
            {
                return new ReadinessCheck(
                    "Central Certificate Store",
                    "Warning",
                    state.Detail,
                    "CCS is optional. Configure and enable it in the CCS tab only if your bindings use it.");
            }

            if (!state.StoreReadable)
            {
                return new ReadinessCheck(
                    "Central Certificate Store",
                    "Failed",
                    $"IIS reports CCS enabled, but the store folder could not be listed: {state.StorePath}",
                    "Check the configured path and the account running this manager.");
            }

            var files = service.ReadStoreFiles(state.StorePath, out var error);
            if (error.Length > 0)
            {
                return new ReadinessCheck(
                    "Central Certificate Store",
                    "Failed",
                    error,
                    "Check store-folder access and refresh CCS state.");
            }

            var unreadable = files.Count(file => file.Status.StartsWith("Unreadable", StringComparison.OrdinalIgnoreCase));
            var detail = $"{files.Count} PFX file(s) listed in {state.StorePath}; {unreadable} unreadable.";
            return unreadable == 0
                ? new ReadinessCheck("Central Certificate Store", "Ready", detail, "")
                : new ReadinessCheck(
                    "Central Certificate Store",
                    "Warning",
                    detail,
                    "Inspect unreadable PFX files; they may need the CCS private-key password.");
        }
        catch (Exception ex)
        {
            return new ReadinessCheck(
                "Central Certificate Store",
                "Warning",
                $"CCS could not be checked: {ex.Message}",
                "Re-read CCS state in the CCS tab. CCS is optional unless a binding uses it.");
        }
    }

    private static ReadinessCheck CheckAcmeClient(string clientPath)
    {
        if (string.IsNullOrWhiteSpace(clientPath))
        {
            return new ReadinessCheck(
                "External ACME client",
                "Ready",
                "Built-in C# ACME v2 (Let's Encrypt) is ready out of the box; no external wacs.exe/Certify binary configured.",
                "Optional: select wacs.exe or Certify.exe in Settings only if you use external handoff automation.");
        }

        try
        {
            var path = Path.GetFullPath(clientPath);
            if (!string.Equals(Path.GetExtension(path), ".exe", StringComparison.OrdinalIgnoreCase))
            {
                return new ReadinessCheck(
                    "External ACME client",
                    "Failed",
                    $"Configured client path is not a Windows executable: {path}",
                    "Select wacs.exe or the Certify client executable in Settings.");
            }

            return File.Exists(path)
                ? new ReadinessCheck(
                    "External ACME client",
                    "Ready",
                    $"Configured executable exists: {path}. Client account and renewal configuration are not inspected.",
                    "Configure the client itself to export PFX files into the handoff folder.")
                : new ReadinessCheck(
                    "External ACME client",
                    "Failed",
                    $"Configured executable was not found: {path}",
                    "Update the executable path in Settings.");
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or NotSupportedException or System.Security.SecurityException)
        {
            return new ReadinessCheck(
                "External ACME client",
                "Failed",
                $"Configured path is invalid: {ex.Message}",
                "Select the installed client executable again in Settings.");
        }
    }

    private static ReadinessCheck CheckHandoff(string folder)
    {
        var directoryCheck = CheckDirectory(
            "Renewal handoff folder",
            folder,
            "Create the folder or configure the ACME client to create/export to it.");
        if (directoryCheck.Status != "Ready")
            return directoryCheck;

        var inventory = new RenewalHandoffService().Read(folder);
        if (!inventory.FolderExists)
        {
            return new ReadinessCheck(
                "Renewal handoff folder",
                "Failed",
                inventory.Error,
                "Check folder access and configure the ACME client to export PFX files there.");
        }

        var unusable = inventory.Files.Count(file => !file.Usable);
        var detail = $"{inventory.Files.Count} PFX file(s) found; {inventory.Files.Count(file => file.Usable)} immediately usable.";
        return unusable == 0
            ? new ReadinessCheck("Renewal handoff folder", "Ready", detail, "")
            : new ReadinessCheck(
                "Renewal handoff folder",
                "Warning",
                detail,
                "Inspect files marked unusable; a PFX may need a password or may not cover its host.");
    }

    private static ReadinessCheck CheckDirectory(string name, string folder, string missingStep)
    {
        if (string.IsNullOrWhiteSpace(folder))
            return new ReadinessCheck(name, "Failed", "No folder is configured.", missingStep);

        string path;
        try
        {
            path = Path.GetFullPath(folder);
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or NotSupportedException or System.Security.SecurityException)
        {
            return new ReadinessCheck(name, "Failed", $"Folder path is invalid: {ex.Message}", missingStep);
        }

        if (!Directory.Exists(path))
        {
            var existsAsFile = File.Exists(path);
            return new ReadinessCheck(
                name,
                existsAsFile ? "Failed" : "Warning",
                existsAsFile ? $"The configured path is a file: {path}" : $"Folder does not exist: {path}",
                missingStep);
        }

        var probePath = Path.Combine(path, $".micron-readiness-{Guid.NewGuid():N}.tmp");
        try
        {
            using (new FileStream(probePath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
            }
            File.Delete(probePath);
            return new ReadinessCheck(name, "Ready", $"Folder is reachable and writable: {path}", "");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or System.Security.SecurityException)
        {
            return new ReadinessCheck(
                name,
                "Failed",
                $"Folder could not be verified as writable: {path}. {ex.Message}",
                "Check the folder path and permissions for the account running the manager.");
        }
        finally
        {
            if (File.Exists(probePath))
            {
                try
                {
                    File.Delete(probePath);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    // The report already marks a failed probe when cleanup follows a write failure.
                }
            }
        }
    }
}
