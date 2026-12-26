using Microsoft.Web.Administration;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

/// <summary>
/// Adds or removes one IIS site binding. Each change copies applicationHost.config to the backup
/// folder first, writes the copy and reads it back, then reads IIS again to confirm the binding is
/// present or gone. Every attempt goes to the change journal.
/// </summary>
public sealed class SiteBindingService
{
    public const string CreateAction = "IIS binding create";
    public const string RemoveAction = "IIS binding remove";

    /// <summary>Checks the site, the address and the existing bindings without changing anything.</summary>
    public BindingChangePreview InspectCreate(
        string siteName,
        string protocol,
        string ipAddress,
        int port,
        string hostName)
    {
        var error = ValidateTarget(protocol, ipAddress, port, hostName);
        if (error.Length > 0)
            return Fail(siteName, error);

        var normalizedProtocol = protocol.Trim().ToLowerInvariant();
        var information = BuildBindingInformation(ipAddress, port, hostName);

        try
        {
            using var manager = new ServerManager();
            var site = FindSite(manager, siteName);
            if (site is null)
                return Fail(siteName, $"Website '{siteName}' was not found in IIS.");

            if (manager.Sites.Any(s => FindBinding(s, normalizedProtocol, information) is not null))
                return Fail(siteName, $"Another IIS website already uses {normalizedProtocol.ToUpperInvariant()} {information}.");

            var summary =
                $"Add {normalizedProtocol.ToUpperInvariant()} binding {information} to '{site.Name}' (#{site.Id}). " +
                "The current IIS configuration is copied to the backup folder and read back before any write. " +
                "After the change, IIS is read again to confirm the binding exists.";
            if (normalizedProtocol == "https")
                summary += " The binding starts without a certificate; assign one before clients use it.";

            return new BindingChangePreview(
                true, "", summary, site.Name, site.Id, normalizedProtocol, information, 0, "", "");
        }
        catch (Exception ex)
        {
            return Fail(siteName, $"IIS could not be read: {ex.Message}");
        }
    }

    /// <summary>Checks that the binding exists and records what the removal has to match.</summary>
    public BindingChangePreview InspectRemove(string siteName, string protocol, string bindingInformation)
    {
        try
        {
            using var manager = new ServerManager();
            var site = FindSite(manager, siteName);
            if (site is null)
                return Fail(siteName, $"Website '{siteName}' was not found in IIS.");

            var binding = FindBinding(site, protocol, bindingInformation);
            if (binding is null)
                return Fail(siteName, $"Binding {bindingInformation} was not found on '{site.Name}'.");

            var thumbprint = binding.CertificateHash is { Length: > 0 } hash ? Convert.ToHexString(hash) : "";
            var store = binding.CertificateStoreName ?? "";
            var summary =
                $"Remove {protocol.ToUpperInvariant()} binding {bindingInformation} from '{site.Name}' (#{site.Id}). " +
                "The current IIS configuration is copied to the backup folder and read back before any change. " +
                "After the change, IIS is read again to confirm the binding is gone.";

            return new BindingChangePreview(
                true, "", summary, site.Name, site.Id, protocol.ToLowerInvariant(),
                binding.BindingInformation, (int)binding.SslFlags, thumbprint, store);
        }
        catch (Exception ex)
        {
            return Fail(siteName, $"IIS could not be read: {ex.Message}");
        }
    }

    /// <summary>Adds the previewed binding after a backup, then reads IIS back.</summary>
    public BindingChangeResult Create(BindingChangePreview preview, BackupService backupService)
    {
        if (!preview.Ok)
            return new BindingChangeResult(false, preview.Error, "", null);

        var target = $"{preview.SiteName} ({preview.BindingInformation})";
        BindingBackupRecord? backup = null;

        try
        {
            using var manager = new ServerManager();
            var site = FindSite(manager, preview.SiteName);
            if (site is null)
                return Refuse("The website no longer exists in IIS. Nothing was written.", CreateAction, target);

            if (manager.Sites.Any(s => FindBinding(s, preview.Protocol, preview.BindingInformation) is not null))
            {
                return Refuse(
                    $"{preview.Protocol.ToUpperInvariant()} binding {preview.BindingInformation} now exists. " +
                    "IIS changed after the preview. Open the preview again and retry. Nothing was written.",
                    CreateAction, target);
            }

            backup = CreateBackup(backupService, preview, BindingBackupActions.CreateBinding);
            site.Bindings.Add(preview.BindingInformation, preview.Protocol);

            try
            {
                manager.CommitChanges();
            }
            catch (Exception commitError)
            {
                // A commit can fail after IIS has already written the binding, and another editor
                // may have added the same binding. Never delete it here: it may not be ours.
                var unconfirmed = Unconfirmed(preview, backup, commitError.Message);
                Journal(CreateAction, target, unconfirmed, "Not confirmed.", false);
                return new BindingChangeResult(false, unconfirmed, "", backup);
            }

            bool exists;
            try
            {
                exists = BindingExists(preview);
            }
            catch (Exception readBackError)
            {
                var unconfirmed = Unconfirmed(preview, backup, readBackError.Message);
                Journal(CreateAction, target, unconfirmed, "Not confirmed.", false);
                return new BindingChangeResult(false, unconfirmed, "", backup);
            }

            if (!exists)
            {
                var error =
                    $"IIS did not show the new binding when it was read back. It may still have been written. " +
                    $"Refresh IIS and check {preview.BindingInformation} on '{preview.SiteName}'. " +
                    $"Nothing was removed automatically. Backup: {backup.FilePath}.";
                Journal(CreateAction, target, error, "Read-back failed.", false);
                return new BindingChangeResult(false, error, "", backup);
            }

            var detail =
                $"Added {preview.Protocol.ToUpperInvariant()} binding {preview.BindingInformation} to '{preview.SiteName}'. " +
                $"Backup: {backup.FilePath}.";
            Journal(CreateAction, target, detail, "IIS was read again and the binding is present.", true);
            return new BindingChangeResult(true, "", detail, backup);
        }
        catch (Exception ex)
        {
            // This path runs before the binding is added, so nothing of this action was written.
            Journal(CreateAction, target, ex.Message, "Not applied.", false);
            return new BindingChangeResult(false, ex.Message, "", backup);
        }
    }

    /// <summary>
    /// Message for a change whose outcome IIS did not confirm. It names the binding to check and
    /// the backup, because the action deliberately leaves the binding in place.
    /// </summary>
    private static string Unconfirmed(BindingChangePreview preview, BindingBackupRecord backup, string reason) =>
        $"{reason} The change may have been applied: refresh IIS and check {preview.BindingInformation} " +
        $"on '{preview.SiteName}'. Nothing was removed automatically. Backup: {backup.FilePath}.";

    /// <summary>Removes the previewed binding after a backup, then reads IIS back.</summary>
    public BindingChangeResult Remove(BindingChangePreview preview, BackupService backupService)
    {
        if (!preview.Ok)
            return new BindingChangeResult(false, preview.Error, "", null);

        var target = $"{preview.SiteName} ({preview.BindingInformation})";
        BindingBackupRecord? backup = null;

        try
        {
            using var manager = new ServerManager();
            var site = FindSite(manager, preview.SiteName);
            var binding = site is null ? null : FindBinding(site, preview.Protocol, preview.BindingInformation);
            if (binding is null)
                return Refuse("The binding no longer exists. Nothing was removed.", RemoveAction, target);

            var thumbprint = binding.CertificateHash is { Length: > 0 } hash ? Convert.ToHexString(hash) : "";
            if ((int)binding.SslFlags != preview.SslFlags ||
                !string.Equals(thumbprint, preview.CertificateThumbprint, StringComparison.OrdinalIgnoreCase))
            {
                return Refuse(
                    $"{preview.BindingInformation} changed after the preview. Open the preview again and retry. " +
                    "Nothing was removed.",
                    RemoveAction, target);
            }

            backup = CreateBackup(backupService, preview, BindingBackupActions.RemoveBinding);
            site!.Bindings.Remove(binding);
            manager.CommitChanges();

            if (BindingExists(preview))
            {
                const string error = "IIS still shows the binding when it was read back. Nothing else was changed.";
                Journal(RemoveAction, target, error, "Read-back failed.", false);
                return new BindingChangeResult(false, error, "", backup);
            }

            var detail =
                $"Removed {preview.Protocol.ToUpperInvariant()} binding {preview.BindingInformation} from '{preview.SiteName}'. " +
                $"Backup: {backup.FilePath}.";
            Journal(RemoveAction, target, detail, "IIS was read again and the binding is gone.", true);
            return new BindingChangeResult(true, "", detail, backup);
        }
        catch (Exception ex)
        {
            Journal(RemoveAction, target, ex.Message, "Not applied.", false);
            return new BindingChangeResult(false, ex.Message, "", backup);
        }
    }

    /// <summary>Turns an address, port and host name into an IIS BindingInformation string.</summary>
    public static string BuildBindingInformation(string ipAddress, int port, string hostName)
    {
        var address = string.IsNullOrWhiteSpace(ipAddress) || ipAddress.Trim() == "*"
            ? "*"
            : ipAddress.Trim();
        return $"{address}:{port}:{hostName.Trim().ToLowerInvariant()}";
    }

    /// <summary>Returns an empty string when the input is valid, or a message that names the problem.</summary>
    public static string ValidateTarget(string protocol, string ipAddress, int port, string hostName)
    {
        var normalized = protocol.Trim().ToLowerInvariant();
        if (normalized is not ("http" or "https"))
            return "Choose HTTP or HTTPS.";

        if (port is < 1 or > 65535)
            return "The port must be between 1 and 65535.";

        var address = ipAddress.Trim();
        if (address.Length > 0 && address != "*" && address.Contains(':') &&
            !(address.StartsWith('[') && address.EndsWith(']')))
        {
            return "Write an IPv6 address in brackets, for example [2001:db8::1].";
        }

        var host = hostName.Trim();
        if (host.Any(char.IsWhiteSpace) || host.Contains(':') || host.Contains('/'))
            return "The host name must not contain spaces, a colon or a slash.";

        return "";
    }

    private static BindingChangePreview Fail(string siteName, string error) =>
        new(false, error, "", siteName, 0, "", "", 0, "", "");

    private static BindingChangeResult Refuse(string error, string action, string target)
    {
        Journal(action, target, error, "Not applied.", false);
        return new BindingChangeResult(false, error, "", null);
    }

    private static BindingBackupRecord CreateBackup(
        BackupService backupService,
        BindingChangePreview preview,
        string action)
    {
        var (ip, port, host) = IisService.ParseBindingInformation(preview.BindingInformation);
        var binding = new BindingRecord
        {
            SiteName = preview.SiteName,
            SiteId = preview.SiteId,
            Protocol = preview.Protocol,
            BindingInformation = preview.BindingInformation,
            IpAddress = ip,
            Port = port,
            HostName = host,
            SslFlags = preview.SslFlags,
            CertificateThumbprint = preview.CertificateThumbprint,
            CertificateStore = preview.CertificateStore
        };

        // Record the HTTP.sys mapping as well, so a rollback knows what the endpoint served
        // before this change, the same way a certificate assignment does.
        var mapping = IisService.CapturePreviousMapping(binding);

        return backupService.CreateBackup(
            binding,
            preview.CertificateThumbprint.Length == 0 ? null : Convert.FromHexString(preview.CertificateThumbprint),
            preview.CertificateStore,
            preview.SslFlags,
            mapping,
            action);
    }

    private static bool BindingExists(BindingChangePreview preview)
    {
        using var manager = new ServerManager();
        var site = FindSite(manager, preview.SiteName);
        return site is not null && FindBinding(site, preview.Protocol, preview.BindingInformation) is not null;
    }

    private static Site? FindSite(ServerManager manager, string siteName) =>
        manager.Sites.FirstOrDefault(s => string.Equals(s.Name, siteName, StringComparison.OrdinalIgnoreCase));

    private static Microsoft.Web.Administration.Binding? FindBinding(Site site, string protocol, string information) =>
        site.Bindings.FirstOrDefault(b =>
            string.Equals(b.Protocol, protocol, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(b.BindingInformation, information, StringComparison.OrdinalIgnoreCase));

    private static void Journal(string action, string target, string detail, string verification, bool ok) =>
        ChangeJournalService.Record(action, target, detail, verification, ok);
}
