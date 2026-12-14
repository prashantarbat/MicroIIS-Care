using System.ComponentModel;

namespace MicronIISSSLManager.Models;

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
