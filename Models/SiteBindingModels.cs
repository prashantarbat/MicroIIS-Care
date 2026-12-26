namespace MicronIISSSLManager.Models;

/// <summary>
/// One planned IIS binding change. The preview records the exact site and binding, and for a
/// removal it also keeps the SSL flags and certificate hash seen at preview time, so the write can
/// refuse a binding that another editor changed in between.
/// </summary>
public sealed record BindingChangePreview(
    bool Ok,
    string Error,
    string Summary,
    string SiteName,
    long SiteId,
    string Protocol,
    string BindingInformation,
    int SslFlags,
    string CertificateThumbprint,
    string CertificateStore);

/// <summary>Outcome of adding or removing one IIS binding, with the backup that recorded it.</summary>
public sealed record BindingChangeResult(bool Ok, string Error, string Detail, BindingBackupRecord? Backup);
