using System.Security;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

public sealed record CcsAdminResult(bool Ok, string Error);

/// <summary>
/// Configures the IIS Central Certificate Store (CCS) directly through the 64-bit Windows Registry
/// and Win32 DPAPI (<c>CryptProtectData</c> with machine scope) without launching <c>powershell.exe</c>.
///
/// The caller re-reads CCS state afterwards to confirm what IIS configuration holds.
/// </summary>
public sealed class CcsAdminService
{
    private readonly ICcsConfigStore _store;

    public CcsAdminService() : this(new CcsNativeStore())
    {
    }

    internal CcsAdminService(ICcsConfigStore store)
    {
        _store = store;
    }

    public CcsAdminResult EnableOrConfigure(
        bool alreadyEnabled,
        string storePath,
        string shareIdentity,
        SecureString? sharePassword,
        SecureString? privateKeyPassword)
    {
        _ = alreadyEnabled;
        if (string.IsNullOrWhiteSpace(storePath))
            return new CcsAdminResult(false, "A CCS store folder or UNC path is required.");

        return _store.EnableOrConfigure(storePath.Trim(), shareIdentity.Trim(), sharePassword, privateKeyPassword);
    }

    public CcsAdminResult Disable() => _store.Disable();

    /// <summary>
    /// Disables CCS and removes stored path, identity, and password values without uninstalling
    /// the IIS <c>Web-CertProvider</c> feature.
    /// </summary>
    public CcsAdminResult Clear() => _store.Clear();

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
}
