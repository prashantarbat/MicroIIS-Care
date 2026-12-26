using System.ComponentModel;

namespace MicronIISSSLManager.Models;

public enum FindingActionKind
{
    None = 0,
    AssignCertificate = 1,
    SyncHttpSys = 2,
    RemoveOrphanMapping = 3,
    InspectBinding = 4,
    ConfigureCcs = 5,
    FixCcsStoreFile = 6,
    ProbeTls = 7,
    AuditTlsProtocols = 8,
    OpenHttpCoverage = 9,
    HardenTls = 10,
    OpenCisChecklist = 11,
    OpenIisPatchCheck = 12,
    RepairPrivateKeyAcl = 13,
    RestartSiteAppPool = 14
}

/// <summary>
/// Structured actionable finding surfaced in Findings (N) and double-clickable to jump
/// directly to the affected binding or launch its recommended remediation workflow.
/// </summary>
public sealed class HealthFinding
{
    [DisplayName("Severity")]
    public string Severity { get; init; } = "Warning";

    [DisplayName("Category")]
    public string Category { get; init; } = "";

    [DisplayName("Site / Target")]
    public string Target { get; init; } = "";

    [DisplayName("Finding")]
    public string Message { get; init; } = "";

    [DisplayName("Recommended next step")]
    public string ActionLabel { get; init; } = "";

    /// <summary>
    /// Set by the suppression store: the accepted-risk text with its review date. It stays blank
    /// for a normal finding and for an expired suppression, which returns to the queue.
    /// </summary>
    [DisplayName("Accepted risk")]
    public string SuppressionText { get; set; } = "";

    /// <summary>True while a saved suppression covers this finding and its review date is in the future.</summary>
    [Browsable(false)]
    public bool SuppressionActive { get; set; }

    [Browsable(false)]
    public FindingActionKind ActionKind { get; init; } = FindingActionKind.None;

    [Browsable(false)]
    public string SiteName { get; init; } = "";

    [Browsable(false)]
    public string BindingInformation { get; init; } = "";

    [Browsable(false)]
    public string EndpointKey { get; init; } = "";

    [Browsable(false)]
    public string HostName { get; init; } = "";

    [Browsable(false)]
    public string Thumbprint { get; init; } = "";

    [Browsable(false)]
    public string AppPoolAccount { get; init; } = "";
}
