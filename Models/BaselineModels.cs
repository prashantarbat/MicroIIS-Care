using System.ComponentModel;

namespace MicronIISSSLManager.Models;

/// <summary>One IIS binding as saved in a baseline. TLS flags and certificate belong to HTTPS rows.</summary>
public sealed record BaselineBinding(
    string SiteName,
    string Protocol,
    string BindingInformation,
    int SslFlags,
    string Thumbprint,
    string Store);

/// <summary>One HTTP.sys SSL mapping as saved in a baseline.</summary>
public sealed record BaselineMapping(
    string Key,
    string Kind,
    string Thumbprint,
    string Store);

/// <summary>CCS configuration as saved in a baseline. Password presence only, never a value.</summary>
public sealed record BaselineCcs(
    string Availability,
    string StorePath,
    string IdentityName,
    bool HasSharePassword,
    bool HasPrivateKeyPassword);

/// <summary>
/// A saved expectation of the server: bindings, TLS flags, HTTP.sys mappings and CCS settings.
/// Secrets are never stored.
/// </summary>
public sealed record BaselineSnapshot(
    int Version,
    DateTime SavedUtc,
    string Machine,
    IReadOnlyList<BaselineBinding> Bindings,
    IReadOnlyList<BaselineMapping> Mappings,
    IReadOnlyList<string> PlainHttpBindings,
    BaselineCcs Ccs);

/// <summary>The state the drift dialog compares against the saved baseline.</summary>
public sealed record BaselineCurrentState(
    IReadOnlyList<BindingRecord> Bindings,
    IReadOnlyList<PlainHttpBinding> HttpBindings,
    IReadOnlyList<HttpSysSslMapping> Mappings,
    CcsState Ccs);

/// <summary>One difference between the saved baseline and the current server.</summary>
public sealed class BaselineDriftRow
{
    [DisplayName("Category")]
    public string Category { get; init; } = "";

    [DisplayName("Target")]
    public string Target { get; init; } = "";

    [DisplayName("Change")]
    public string Change { get; init; } = "";

    [DisplayName("Baseline")]
    public string Before { get; init; } = "";

    [DisplayName("Now")]
    public string After { get; init; } = "";
}

/// <summary>The result of comparing the saved baseline with the server as it is now.</summary>
public sealed record BaselineDriftReport(
    string BaselineFile,
    DateTime? SavedUtc,
    string Machine,
    IReadOnlyList<BaselineDriftRow> Rows,
    string Summary)
{
    public bool HasDrift => Rows.Count > 0;
}
