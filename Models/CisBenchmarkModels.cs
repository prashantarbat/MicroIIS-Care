using System.ComponentModel;

namespace MicronIISSSLManager.Models;

/// <summary>The state text a CIS checklist row shows.</summary>
public static class CisBenchmarkStatus
{
    public const string Compliant = "Compliant";
    public const string NotCompliant = "Not compliant";
    public const string ManualCheck = "Manual check";
    public const string HandledElsewhere = "Handled elsewhere";
    public const string Unreadable = "Could not read";
}

/// <summary>How a CIS IIS 10 checklist control is handled.</summary>
public enum CisBenchmarkKind
{
    /// <summary>Read and written by MICRON in applicationHost.config.</summary>
    IisConfiguration,

    /// <summary>Handled by another MICRON workflow, such as TLS Hardening or HSTS.</summary>
    HandledElsewhere,

    /// <summary>Needs a person; MICRON only reports it.</summary>
    Manual
}

/// <summary>
/// One CIS IIS 10 benchmark control. The dialog shows the current and target values and lets the
/// operator mark the controls to apply.
/// </summary>
public sealed class CisBenchmarkItem
{
    /// <summary>True when the operator marked this control for the next apply.</summary>
    [DisplayName("Apply")]
    public bool Selected { get; set; }

    [DisplayName("CIS")]
    public string Id { get; init; } = "";

    [DisplayName("Level")]
    public string Level { get; init; } = "";

    [DisplayName("Control")]
    public string Control { get; init; } = "";

    [DisplayName("Current")]
    public string Current { get; init; } = "";

    [DisplayName("Target")]
    public string Target { get; init; } = "";

    [DisplayName("State")]
    public string Status { get; init; } = "";

    [Browsable(false)]
    public string Guidance { get; init; } = "";

    [Browsable(false)]
    public CisBenchmarkKind Kind { get; init; }

    /// <summary>True when this control can be written by MICRON and IIS could be read.</summary>
    [Browsable(false)]
    public bool CanApply =>
        Kind == CisBenchmarkKind.IisConfiguration && Status != CisBenchmarkStatus.Unreadable;
}

/// <summary>Outcome of applying one CIS checklist selection.</summary>
public sealed record CisBenchmarkResult(
    bool Ok,
    string Error,
    string Detail,
    IReadOnlyList<string> StillNotCompliant,
    string BackupPath);
