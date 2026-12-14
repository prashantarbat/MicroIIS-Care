using System.ComponentModel;

namespace MicronIISSSLManager.Models;

/// <summary>
/// One HTTPS binding's renewal posture, computed read-only from the IIS binding, the CCS store file
/// that serves it, and the last TLS probe. Nothing here renews, stages, or reads credentials.
/// </summary>
public sealed class RenewalRow
{
    [DisplayName("Site")]
    public string SiteName { get; init; } = "";

    [DisplayName("Binding")]
    public string BindingInformation { get; init; } = "";

    [DisplayName("Host")]
    public string HostName { get; init; } = "";

    [DisplayName("Served by")]
    public string ServedBy { get; init; } = "";

    [DisplayName("Certificate")]
    public string Certificate { get; init; } = "";

    [DisplayName("Expires")]
    public string Expires { get; init; } = "";

    [DisplayName("Days left")]
    public string DaysLeft { get; init; } = "";

    [DisplayName("Renewal due")]
    public string Due { get; init; } = "";

    [DisplayName("Probe expiry")]
    public string ProbeExpiry { get; init; } = "";

    [DisplayName("Verdict")]
    public string Verdict { get; init; } = "";

    [DisplayName("Handoff PFX")]
    public string Handoff { get; init; } = "";

    [Browsable(false)]
    public bool HandoffReady { get; init; }

    /// <summary>True when the binding is served from the central certificate store, so no binding change is needed to renew it.</summary>
    [Browsable(false)]
    public bool UsesCcs { get; init; }

    /// <summary>Ordering only: expired, due soon, unknown, not due.</summary>
    [Browsable(false)]
    public int SortRank { get; init; }

    [Browsable(false)]
    public int SortDays { get; init; } = int.MaxValue;
}
