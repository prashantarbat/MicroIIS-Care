using System.Runtime.InteropServices;
using System.Security;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

public sealed record CcsAdminResult(bool Ok, string Error);

/// <summary>
/// Changes the IIS central certificate store with the IISAdministration cmdlets
/// (<c>Enable-</c>/<c>Set-</c>/<c>Disable-IISCentralCertProvider</c>).
///
/// The cmdlets run in one Windows PowerShell process. Passwords are never put on its command line or
/// in a file: they travel inside the script text on standard input, where the cmdlet's
/// <see cref="SecureString"/> parameter is built from them. The caller re-reads the state afterwards:
/// a cmdlet that returns without error is not the same as a confirmed state, and one that errors may
/// still have applied part of its change.
/// </summary>
public sealed class CcsAdminService
{
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(60);

    private static readonly IReadOnlyDictionary<string, string> NoParameters =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

    public CcsAdminResult EnableOrConfigure(
        bool alreadyEnabled,
        string storePath,
        string shareIdentity,
        SecureString? sharePassword,
        SecureString? privateKeyPassword)
    {
        var parameters = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (!string.IsNullOrWhiteSpace(storePath))
            parameters["CertStoreLocation"] = storePath.Trim();

        if (!string.IsNullOrWhiteSpace(shareIdentity))
            parameters["UserName"] = shareIdentity.Trim();

        var secrets = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (sharePassword is not null)
            secrets["Password"] = Reveal(sharePassword);

        if (privateKeyPassword is not null)
            secrets["PrivateKeyPassword"] = Reveal(privateKeyPassword);

        return Run(alreadyEnabled ? "Set-IISCentralCertProvider" : "Enable-IISCentralCertProvider", parameters, secrets);
    }

    public CcsAdminResult Disable() => Run("Disable-IISCentralCertProvider", NoParameters, NoParameters);

    /// <summary>
    /// Clears all CCS provider settings via <c>Clear-IISCentralCertProvider -Force</c>, removing
    /// stored path, identity, and password configuration without uninstalling the IIS feature.
    /// </summary>
    public CcsAdminResult Clear() => Run("Clear-IISCentralCertProvider", NoParameters, NoParameters, ["Force"]);

    /// <summary>
    /// Restores CCS enabled state, store path, and share identity from a recorded snapshot.
    /// Passwords are never stored in snapshots, so callers supply them when required.
    /// </summary>
    public CcsAdminResult RestoreSnapshot(
        CcsBackupRecord snapshot,
        bool currentlyEnabled,
        SecureString? sharePassword,
        SecureString? privateKeyPassword)
    {
        if (string.Equals(snapshot.Availability, nameof(CcsAvailability.Disabled), StringComparison.OrdinalIgnoreCase))
            return currentlyEnabled ? Disable() : new CcsAdminResult(true, "");

        if (string.IsNullOrWhiteSpace(snapshot.StorePath))
            return new CcsAdminResult(false, "The selected snapshot has no store path recorded.");

        return EnableOrConfigure(
            currentlyEnabled,
            snapshot.StorePath,
            snapshot.IdentityName,
            sharePassword,
            privateKeyPassword);
    }

    private static CcsAdminResult Run(
        string command,
        IReadOnlyDictionary<string, string> parameters,
        IReadOnlyDictionary<string, string> secrets,
        IReadOnlyCollection<string>? switches = null)
    {
        var result = IisPowerShell.Invoke(command, parameters, secrets, Timeout, switches);
        return new CcsAdminResult(result.Ok, result.Error);
    }

    /// <summary>
    /// The SecureString has to become text for the pipe; the buffer is zeroed afterwards. The string
    /// itself is short-lived managed memory and is never logged, formatted, or written to disk.
    /// </summary>
    private static string Reveal(SecureString secret)
    {
        var pointer = Marshal.SecureStringToGlobalAllocUnicode(secret);
        try
        {
            return Marshal.PtrToStringUni(pointer) ?? "";
        }
        finally
        {
            Marshal.ZeroFreeGlobalAllocUnicode(pointer);
        }
    }
}
