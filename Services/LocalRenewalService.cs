using System.Security;
using System.Security.Cryptography.X509Certificates;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

/// <summary>
/// Outcome of a LocalMachine renewal: Ok means the certificate is in the machine store and assigned to
/// the binding, with Backup naming the record that undoes the assignment. A failure after the import
/// keeps Imported true and the thumbprint, because the certificate is then in the store even though
/// nothing was assigned.
/// </summary>
public sealed record LocalRenewalResult(
    bool Ok,
    string Error,
    string Detail,
    BindingBackupRecord? Backup,
    string Thumbprint,
    string Expiry,
    bool Imported);

/// <summary>
/// Renews a binding that IIS serves from a LocalMachine certificate: import the handoff PFX into the
/// machine store, then assign it to the binding through <see cref="IisService.AssignCertificate"/>,
/// which records a binding backup first and restores the previous association when its commit fails.
///
/// The import is not undone by Backups &amp; Rollback: that restores the binding and its HTTP.sys
/// mapping, and the imported certificate stays in LocalMachine\My.
/// </summary>
public sealed class LocalRenewalService
{
    public const string StoreName = "My";

    private readonly Action<X509Certificate2> _import;
    private readonly Func<BindingRecord, string, string, BindingBackupRecord> _assign;

    public LocalRenewalService(
        Action<X509Certificate2>? import = null,
        Func<BindingRecord, string, string, BindingBackupRecord>? assign = null,
        BackupService? backupService = null)
    {
        _import = import ?? ImportIntoMachineStore;
        _assign = assign ?? ((binding, thumbprint, store) =>
            new IisService().AssignCertificate(binding, thumbprint, store, backupService));
    }

    /// <summary>
    /// Imports and assigns the PFX the plan validated. The file is read again here with a machine key
    /// so it can be persisted, and its thumbprint must still match the planned one: a handoff file
    /// replaced between the plan and the commit is refused before anything is imported.
    /// </summary>
    public LocalRenewalResult Commit(BindingRecord binding, string pfxPath, string plannedThumbprint, SecureString? password = null)
    {
        X509Certificate2 certificate;
        try
        {
            certificate = X509CertificateLoader.LoadPkcs12FromFile(
                pfxPath,
                PfxFile.Reveal(password),
                // Machine store, persisted for IIS. The private key is deliberately not marked
                // exportable: nothing in this tool exports it.
                X509KeyStorageFlags.MachineKeySet |
                X509KeyStorageFlags.PersistKeySet);
        }
        catch (Exception ex)
        {
            return Fail($"The handoff PFX could not be opened for import: {ex.Message}", "", false);
        }

        using (certificate)
        {
            var thumbprint = certificate.Thumbprint ?? "";

            if (!IisService.Normalize(thumbprint).Equals(IisService.Normalize(plannedThumbprint), StringComparison.Ordinal))
            {
                return Fail(
                    $"The handoff PFX changed after the plan was built: it now holds {thumbprint}, not {plannedThumbprint}. " +
                    "Nothing was imported and no binding was changed; review the plan again.",
                    thumbprint, false);
            }

            try
            {
                _import(certificate);
            }
            catch (Exception ex)
            {
                return Fail($"The certificate could not be imported into LocalMachine\\{StoreName}: {ex.Message}", thumbprint, false);
            }

            try
            {
                var backup = _assign(binding, thumbprint, StoreName);
                return new LocalRenewalResult(
                    true,
                    "",
                    $"Imported {certificate.Subject} into LocalMachine\\{StoreName} and assigned it to " +
                    $"{binding.SiteName} {binding.BindingInformation}; SSL flags are unchanged.",
                    backup,
                    thumbprint,
                    certificate.NotAfter.ToString("yyyy-MM-dd"),
                    true);
            }
            catch (Exception ex)
            {
                return Fail(
                    $"The certificate is now in LocalMachine\\{StoreName} as {thumbprint}, but the binding was not changed: {ex.Message}",
                    thumbprint,
                    true);
            }
        }
    }

    private static void ImportIntoMachineStore(X509Certificate2 certificate)
    {
        using var store = new X509Store(StoreName, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadWrite);
        store.Add(certificate);
    }

    private static LocalRenewalResult Fail(string error, string thumbprint, bool imported) =>
        new(false, error, "", null, thumbprint, "", imported);
}
