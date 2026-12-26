namespace MicronIISSSLManager.Models;

/// <summary>
/// What IIS could confirm about the IIS Central Certificate Store (CCS).
/// "Disabled" is a normal state: installing the feature leaves the store disabled, so a CCS-enabled
/// binding cannot be served until the store is explicitly enabled. Feature absence is never inferred:
/// when IIS does not answer, the state is <see cref="Unconfirmed"/>.
/// </summary>
public enum CcsAvailability
{
    /// <summary>The IIS configuration could not be found, so nothing about CCS can be read.</summary>
    IisUnavailable,

    /// <summary>IIS confirmed CCS is installed but disabled. CCS bindings cannot be served.</summary>
    Disabled,

    /// <summary>IIS confirmed CCS is enabled; certificates are read from the store folder.</summary>
    Enabled,

    /// <summary>IIS did not confirm the state; registry hints are shown but nothing is asserted.</summary>
    Unconfirmed,

    /// <summary>
    /// IIS could not be asked, but registry values describe a configuration. They are shown as the
    /// fallback state and are explicitly unverified, never asserted as fact.
    /// </summary>
    Unverified
}

/// <summary>
/// Read-only snapshot of the CCS provider configuration. Secrets are never captured: only whether a
/// password is configured, never its value.
/// </summary>
public sealed record CcsState
{
    public CcsAvailability Availability { get; init; }

    /// <summary>Folder or UNC share IIS reads certificate files from. Empty when unknown or not configured.</summary>
    public string StorePath { get; init; } = "";

    /// <summary>Configured share identity (user name only), empty when the app pool identity is used.</summary>
    public string IdentityName { get; init; } = "";

    public bool HasSharePassword { get; init; }

    public bool HasPrivateKeyPassword { get; init; }

    /// <summary>
    /// Where the state came from: "IIS CentralCertProvider registry" for a confirmed answer, or
    /// "registry values (unverified)" / "no registry data" when IIS did not confirm the state.
    /// </summary>
    public string Source { get; init; } = "";

    /// <summary>Whether the store folder could be listed; false means the files cannot be inventoried.</summary>
    public bool StoreReadable { get; init; }

    /// <summary>
    /// True when this answer came from the cached provider state rather than a fresh IIS query.
    /// The text says so, and an explicit re-read clears it.
    /// </summary>
    public bool FromCache { get; init; }

    /// <summary>One-line explanation of the state, including where it came from.</summary>
    public string Detail { get; init; } = "";

    public IReadOnlyList<string> Warnings { get; init; } = Array.Empty<string>();

    public bool Enabled => Availability == CcsAvailability.Enabled;
}
