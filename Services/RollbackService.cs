using Microsoft.Web.Administration;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

/// <summary>
/// Reverts one assignment using its backup record: only the recorded IIS binding and only the
/// HTTP.sys mapping that binding used. applicationHost.config is never restored wholesale, so
/// unrelated IIS changes made after the backup are preserved.
/// </summary>
public sealed class RollbackService
{
    private readonly HttpSysService _httpSys = new();

    public RollbackReport Restore(BindingBackupRecord backup)
    {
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

    private static RollbackStep Step(string target, string status, string detail) =>
        new() { Target = target, Status = status, Detail = detail };
}
