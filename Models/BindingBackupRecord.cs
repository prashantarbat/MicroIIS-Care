using System.ComponentModel;

namespace MicronIISSSLManager.Models;

/// <summary>The change that a binding backup record can undo.</summary>
public static class BindingBackupActions
{
    /// <summary>A certificate assignment: put the previous certificate back.</summary>
    public const string CertificateAssignment = "Certificate assignment";

    /// <summary>Recorded before a binding was added: restore removes that binding again.</summary>
    public const string CreateBinding = "Create binding";

    /// <summary>Recorded before a binding was removed: restore adds the binding back.</summary>
    public const string RemoveBinding = "Remove binding";
}

/// <summary>
/// One pre-assignment backup written before a certificate was assigned. It identifies a single
/// IIS binding and the HTTP.sys mapping it used, which is what a targeted rollback restores.
/// </summary>
public sealed class BindingBackupRecord
{
    public string FilePath { get; init; } = "";

    public int BackupVersion { get; init; }

    public DateTime CreatedLocal { get; init; }

    public DateTime CreatedUtc { get; init; }

    public string SiteName { get; init; } = "";

    public long SiteId { get; init; }

    public string Protocol { get; init; } = "";

    public string BindingInformation { get; init; } = "";

    public string PreviousThumbprint { get; init; } = "";

    public string PreviousStore { get; init; } = "";

    public int SslFlags { get; init; }

    /// <summary>What the record was taken before; empty means a certificate assignment.</summary>
    public string Action { get; init; } = BindingBackupActions.CertificateAssignment;

    /// <summary>HTTP.sys key the binding relied on, e.g. <c>ip:port</c>, <c>hostname:port</c>, <c>ccs:port</c>.</summary>
    public string MappingKey { get; init; } = "";

    public string PreviousMappingThumbprint { get; init; } = "";

    public string PreviousMappingStore { get; init; } = "";

    public string PreviousMappingApplicationId { get; init; } = "";

    /// <summary>Reference copy of applicationHost.config taken before the change.</summary>
    public string ConfigBackupPath { get; init; } = "";

    [DisplayName("Created")]
    public string CreatedDisplay => CreatedLocal.ToString("yyyy-MM-dd HH:mm:ss");

    [DisplayName("Website")]
    public string SiteDisplay => SiteId > 0 ? $"{SiteName} (#{SiteId})" : SiteName;

    [DisplayName("Binding")]
    public string BindingDisplay => BindingInformation;

    [DisplayName("Recorded change")]
    public string ActionDisplay => Action.Length == 0 ? "Not recorded (older record)" : Action;

    [DisplayName("SSL flags")]
    public int SslFlagsDisplay => SslFlags;

    [DisplayName("Previous certificate")]
    public string PreviousCertificate => PreviousThumbprint.Length == 0
        ? "(none recorded)"
        : $"{PreviousThumbprint} ({PreviousStore})";

    [DisplayName("HTTP.sys mapping")]
    public string MappingDisplay => MappingKey.Length == 0
        ? "(not recorded)"
        : PreviousMappingThumbprint.Length == 0
            ? $"{MappingKey} (no hash recorded)"
            : $"{MappingKey} -> {PreviousMappingThumbprint}";

    [DisplayName("Record")]
    public string RecordName => Path.GetFileName(FilePath);

    [DisplayName("Restorable")]
    public string Restorable { get; set; } = "";
}
