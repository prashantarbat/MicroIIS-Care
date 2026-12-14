using System.ComponentModel;

namespace MicronIISSSLManager.Models;

/// <summary>
/// One plain HTTP endpoint shown on the HTTP Coverage tab, with the site-level context needed to
/// judge it: whether the same site also has an HTTPS binding, and whether the endpoint is loopback.
/// </summary>
public sealed class PlainHttpEndpointRow
{
    [DisplayName("Site")]
    public string SiteName { get; init; } = "";

    [DisplayName("Endpoint")]
    public string Endpoint { get; init; } = "";

    [DisplayName("Host name")]
    public string HostName { get; init; } = "";

    [DisplayName("Port")]
    public int Port { get; init; }

    [DisplayName("HTTPS binding")]
    public string Https => SiteHasHttps ? "Yes" : "No";

    [DisplayName("Assessment")]
    public string Assessment =>
        IsLoopback ? "Loopback only"
        : SiteHasHttps ? "Plain HTTP alongside HTTPS"
        : "No HTTPS";

    [DisplayName("Binding")]
    public string BindingInformation { get; init; } = "";

    /// <summary>Result of the live check, empty until the user runs Check endpoints.</summary>
    [DisplayName("Live check")]
    public string LiveCheck { get; set; } = "";

    /// <summary>When the live check last ran for this endpoint. Results survive a refresh.</summary>
    [DisplayName("Checked")]
    public string CheckedText { get; set; } = "";

    [Browsable(false)]
    public string PhysicalPath { get; init; } = "";

    [Browsable(false)]
    public bool SiteHasHttps { get; init; }

    [Browsable(false)]
    public bool IsLoopback { get; init; }
}
