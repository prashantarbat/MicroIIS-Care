using Microsoft.Web.Administration;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

/// <summary>
/// Reverts one recorded change using its backup record: a certificate assignment, an added
/// binding, or a removed binding. Only the recorded IIS binding and the HTTP.sys mapping it used
/// are touched. applicationHost.config is never restored wholesale, so unrelated IIS changes made
/// after the backup are preserved.
/// </summary>
public sealed class RollbackService
{
    private readonly HttpSysService _httpSys = new();

    public RollbackReport Restore(BindingBackupRecord backup)
    {
        if (string.Equals(backup.Action, BindingBackupActions.CreateBinding, StringComparison.Ordinal))
        {
            return new RollbackReport
            {
                Summary = $"{backup.SiteName} / {backup.BindingInformation} (remove the added binding)",
                // The mapping is checked after the IIS change, because committing a binding makes
                // IIS update its HTTP.sys mapping itself.
                Steps = [RemoveAddedBinding(backup), RestoreMapping(backup)]
            };
        }

        if (string.Equals(backup.Action, BindingBackupActions.RemoveBinding, StringComparison.Ordinal))
        {
            return new RollbackReport
            {
                Summary = $"{backup.SiteName} / {backup.BindingInformation} (add the removed binding back)",
                // Put the recorded HTTP.sys mapping back as well, not only the IIS binding.
                Steps = [AddRemovedBinding(backup), RestoreMapping(backup)]
            };
        }

        if (backup.Action.Length == 0 &&
            string.IsNullOrWhiteSpace(backup.PreviousThumbprint) &&
            string.IsNullOrWhiteSpace(backup.MappingKey))
        {
            return new RollbackReport
            {
                Summary = $"{backup.SiteName} / {backup.BindingInformation}",
                Steps =
                [
                    Step("Previous state", "Skipped",
                        "This older record holds no previous certificate and no HTTP.sys mapping, so there " +
                        "is nothing to restore. Refresh IIS to see the current state.")
                ]
            };
        }

        var steps = new List<RollbackStep>
        {
            RestoreIisBinding(backup),
            // The mapping is checked after the IIS change, because committing an SNI binding makes
            // IIS update its HTTP.sys mapping itself.
            RestoreMapping(backup)
        };

        return new RollbackReport
        {
            Summary = $"{backup.SiteName} / {backup.BindingInformation}",
            Steps = steps
        };
    }

    private static RollbackStep RestoreIisBinding(BindingBackupRecord backup)
    {
        const string target = "IIS binding";

        if (string.IsNullOrWhiteSpace(backup.PreviousThumbprint))
            return Step(target, "Skipped",
                "The backup recorded no previous certificate, so there is nothing to restore on the IIS binding.");

        try
        {
            using var manager = new ServerManager();

            var site = manager.Sites.FirstOrDefault(s =>
                           s.Id == backup.SiteId && string.Equals(s.Name, backup.SiteName, StringComparison.Ordinal))
                       ?? manager.Sites.FirstOrDefault(s =>
                           string.Equals(s.Name, backup.SiteName, StringComparison.OrdinalIgnoreCase))
                       ?? throw new InvalidOperationException($"Website '{backup.SiteName}' no longer exists.");

            var binding = site.Bindings.FirstOrDefault(b =>
                              string.Equals(b.Protocol, backup.Protocol, StringComparison.OrdinalIgnoreCase) &&
                              string.Equals(b.BindingInformation, backup.BindingInformation,
                                  StringComparison.OrdinalIgnoreCase))
                          ?? throw new InvalidOperationException(
                              "The recorded HTTPS binding no longer exists on that website.");

            var currentFlags = (int)binding.SslFlags;
            if (currentFlags != backup.SslFlags)
                return Step(target, "Skipped",
                    $"SSL flags changed since the backup ({backup.SslFlags} -> {currentFlags}), so the binding " +
                    "is no longer the one that was recorded.");

            var currentHash = binding.CertificateHash is { Length: > 0 } hash
                ? Convert.ToHexString(hash)
                : "";

            if (IisService.Normalize(currentHash) == IisService.Normalize(backup.PreviousThumbprint))
                return Step(target, "Skipped", "The binding already has the backed-up certificate.");

            using var certificate = IisService.FindCertificate(backup.PreviousThumbprint, backup.PreviousStore);
            if (certificate is null || !certificate.HasPrivateKey)
                return Step(target, "Failed",
                    "The backed-up certificate is missing from its store or its private key is unavailable.");

            binding.CertificateHash = certificate.GetCertHash();
            binding.CertificateStoreName = backup.PreviousStore;
            manager.CommitChanges();

            return Step(target, "Done",
                $"Restored {backup.PreviousThumbprint} from store '{backup.PreviousStore}'.");
        }
        catch (Exception ex)
        {
            return Step(target, "Failed", ex.Message);
        }
    }

    private RollbackStep RestoreMapping(BindingBackupRecord backup)
    {
        const string target = "HTTP.sys mapping";

        if (string.IsNullOrWhiteSpace(backup.MappingKey))
            return Step(target, "Skipped", "The backup recorded no HTTP.sys mapping.");

        if (string.IsNullOrWhiteSpace(backup.PreviousMappingThumbprint))
            return Step(target, "Skipped",
                $"The recorded mapping ({backup.MappingKey}) had no certificate hash, which is the central " +
                "certificate store case; CCS mappings are not modified by assignment.");

        try
        {
            var discovery = _httpSys.GetSslMappings();
            if (!discovery.Succeeded)
                return Step(target, "Failed", $"HTTP.sys mappings could not be read: {discovery.Error}");

            var current = discovery.Mappings.FirstOrDefault(m =>
                string.Equals(m.Key, backup.MappingKey, StringComparison.OrdinalIgnoreCase));

            if (current is not null &&
                IisService.Normalize(current.CertificateThumbprint) ==
                IisService.Normalize(backup.PreviousMappingThumbprint))
            {
                return Step(target, "Skipped", $"{backup.MappingKey} already serves the backed-up certificate.");
            }

            var store = string.IsNullOrWhiteSpace(backup.PreviousMappingStore)
                ? "My"
                : backup.PreviousMappingStore;

            var written = _httpSys.WriteMapping(
                backup.MappingKey,
                backup.PreviousMappingThumbprint,
                store,
                backup.PreviousMappingApplicationId);

            return Step(target, written.Succeeded ? "Done" : "Failed", written.Message);
        }
        catch (Exception ex)
        {
            return Step(target, "Failed", ex.Message);
        }
    }

    /// <summary>
    /// Undoes a recorded binding add. It removes the binding only while it still looks like the one
    /// that was added; a binding that gained SSL flags or a certificate is left alone.
    /// </summary>
    private static RollbackStep RemoveAddedBinding(BindingBackupRecord backup)
    {
        const string target = "IIS binding";

        try
        {
            using var manager = new ServerManager();
            var site = FindSite(manager, backup);
            if (site is null)
                return Step(target, "Failed", $"Website '{backup.SiteName}' no longer exists.");

            var binding = FindBinding(site, backup);
            if (binding is null)
                return Step(target, "Skipped", $"Binding {backup.BindingInformation} is already absent.");

            var thumbprint = binding.CertificateHash is { Length: > 0 } hash ? Convert.ToHexString(hash) : "";
            if (thumbprint.Length > 0 || (int)binding.SslFlags != backup.SslFlags)
            {
                return Step(target, "Skipped",
                    $"{backup.BindingInformation} now has certificate {(thumbprint.Length == 0 ? "(none)" : thumbprint)} " +
                    $"and SSL flags {(int)binding.SslFlags}. It changed after the backup, so it is not removed.");
            }

            site.Bindings.Remove(binding);
            manager.CommitChanges();
            return Step(target, "Done",
                $"Removed {backup.Protocol.ToUpperInvariant()} binding {backup.BindingInformation} again.");
        }
        catch (Exception ex)
        {
            return Step(target, "Failed", ex.Message);
        }
    }

    /// <summary>Undoes a recorded binding removal by adding the binding back.</summary>
    private static RollbackStep AddRemovedBinding(BindingBackupRecord backup)
    {
        const string target = "IIS binding";

        try
        {
            using var manager = new ServerManager();
            var site = FindSite(manager, backup);
            if (site is null)
                return Step(target, "Failed", $"Website '{backup.SiteName}' no longer exists.");

            if (FindBinding(site, backup) is not null)
                return Step(target, "Skipped", $"Binding {backup.BindingInformation} already exists.");

            var binding = site.Bindings.Add(backup.BindingInformation, backup.Protocol);
            binding.SslFlags = (SslFlags)backup.SslFlags;

            var note = "";
            if (!string.IsNullOrWhiteSpace(backup.PreviousThumbprint))
            {
                var store = string.IsNullOrWhiteSpace(backup.PreviousStore) ? "My" : backup.PreviousStore;
                using var certificate = IisService.FindCertificate(backup.PreviousThumbprint, store);
                if (certificate is not null)
                {
                    binding.CertificateHash = certificate.GetCertHash();
                    binding.CertificateStoreName = store;
                    note = $" The certificate {backup.PreviousThumbprint} was attached again.";
                }
                else
                {
                    note = $" The certificate {backup.PreviousThumbprint} is no longer in LocalMachine\\{store}, " +
                        "so the binding has no certificate. Assign one.";
                }
            }

            manager.CommitChanges();
            return Step(target, "Done",
                $"Added {backup.Protocol.ToUpperInvariant()} binding {backup.BindingInformation} back.{note}");
        }
        catch (Exception ex)
        {
            return Step(target, "Failed", ex.Message);
        }
    }

    private static Site? FindSite(ServerManager manager, BindingBackupRecord backup) =>
        manager.Sites.FirstOrDefault(s =>
            s.Id == backup.SiteId && string.Equals(s.Name, backup.SiteName, StringComparison.Ordinal))
        ?? manager.Sites.FirstOrDefault(s =>
            string.Equals(s.Name, backup.SiteName, StringComparison.OrdinalIgnoreCase));

    private static Microsoft.Web.Administration.Binding? FindBinding(Site site, BindingBackupRecord backup) =>
        site.Bindings.FirstOrDefault(b =>
            string.Equals(b.Protocol, backup.Protocol, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(b.BindingInformation, backup.BindingInformation, StringComparison.OrdinalIgnoreCase));

    private static RollbackStep Step(string target, string status, string detail) =>
        new() { Target = target, Status = status, Detail = detail };
}
