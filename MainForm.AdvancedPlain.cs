using MicronIISSSLManager.Models;
using MicronIISSSLManager.UI;

namespace MicronIISSSLManager;

/// <summary>
/// Plain-language column names, hidden technical columns, and cell wording for the advanced tabs.
/// The same pattern as "My websites" and "My certificates": common columns stay visible in plain
/// words, and the rest appear only when "Show technical columns" is ticked.
/// </summary>
public sealed partial class MainForm
{
    private readonly CheckBox _mapTechnical = new() { Text = "Show technical columns", AutoSize = true };
    private readonly CheckBox _coverageTechnical = new() { Text = "Show technical columns", AutoSize = true };
    private readonly CheckBox _ccsTechnical = new() { Text = "Show technical columns", AutoSize = true };
    private readonly CheckBox _renewalTechnical = new() { Text = "Show technical columns", AutoSize = true };
    private readonly CheckBox _backupTechnical = new() { Text = "Show technical columns", AutoSize = true };
    private readonly CheckBox _farmTechnical = new() { Text = "Show technical columns", AutoSize = true };

    private static readonly string[] PlainMappingColumns =
        ["IisBinding", "ServedCertificate", "Status"];
    private static readonly string[] PlainCoverageColumns =
        ["SiteName", "Endpoint", "Assessment", "LiveCheck", "CheckedText"];
    private static readonly string[] PlainCcsBindingColumns =
        ["SiteName", "HostName", "ResolvedFile", "Status"];
    private static readonly string[] PlainCcsFileColumns =
        ["FileName", "Subject", "Expires", "Naming", "Status"];
    private static readonly string[] PlainRenewalColumns =
        ["SiteName", "HostName", "Expires", "DaysLeft", "Due", "Verdict", "Handoff"];
    private static readonly string[] SimpleRenewalColumns =
        ["SiteName", "HostName", "Expires", "Verdict"];
    private static readonly string[] PlainHandoffColumns =
        ["FileName", "HostName", "Expires", "Status"];
    private static readonly string[] PlainBackupColumns =
        ["CreatedDisplay", "SiteDisplay", "BindingDisplay", "ActionDisplay", "PreviousCertificate", "Restorable"];
    private static readonly string[] PlainCcsSnapshotColumns =
        ["CreatedDisplay", "ActionDisplay", "StateDisplay", "StorePathDisplay", "IdentityDisplay", "PasswordDisplay"];
    private static readonly string[] PlainCcsFileBackupColumns =
        ["CreatedDisplay", "ActionDisplay", "FileDisplay", "Restorable"];
    private static readonly string[] PlainFarmColumns =
        ["ServerName", "SiteName", "HostName", "CertificateExpiry", "CertificateStatus", "Consistency", "DirectTlsStatus"];

    private static void ApplyPlainColumns(
        DataGridView grid,
        bool showTechnical,
        string[] plainColumns,
        params (string Name, string Header)[] headers)
    {
        if (grid.Columns.Count == 0) return;
        var headerByName = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var (name, header) in headers)
            headerByName[name] = header;
        foreach (DataGridViewColumn col in grid.Columns)
        {
            if (headerByName.TryGetValue(col.Name, out var header))
                col.HeaderText = header;
            col.Visible = showTechnical || plainColumns.Contains(col.Name);
        }
        ResizePlainGrid(grid);
    }

    private void ApplyMappingColumns() => ApplyPlainColumns(_mappings, _mapTechnical.Checked, PlainMappingColumns,
        ("Endpoint", "Connection address"),
        ("EndpointType", "Address type"),
        ("IisBinding", "Website in IIS"),
        ("SslMode", "Secure mode"),
        ("ServedCertificate", "Certificate visitors get"),
        ("StoreName", "Certificate store"),
        ("CentralStore", "Shared folder"),
        ("Status", "Does it match?"));

    private void ApplyCoverageColumns() => ApplyPlainColumns(_plainHttpGrid, _coverageTechnical.Checked, PlainCoverageColumns,
        ("SiteName", "Website"),
        ("Endpoint", "Unsafe address"),
        ("HostName", "Web address"),
        ("Port", "Port"),
        ("Https", "Has a secure address?"),
        ("Assessment", "What is the problem"),
        ("BindingInformation", "IIS address"),
                    ("LiveCheck", "What it does now"),
        ("CheckedText", "Checked at"));

    private void ApplyCcsColumns()
    {
        ApplyPlainColumns(_ccsBindings, _ccsTechnical.Checked, PlainCcsBindingColumns,
            ("SiteName", "Website"),
            ("BindingInformation", "Web address in IIS"),
            ("HostName", "Web address"),
            ("ExpectedFile", "File name IIS looks for"),
            ("ResolvedFile", "File IIS found"),
            ("Status", "Result"),
            ("Ok", "Works?"));
        ApplyPlainColumns(_ccsFiles, _ccsTechnical.Checked, PlainCcsFileColumns,
            ("FileName", "File name"),
            ("Naming", "File name matches?"),
            ("Subject", "Certificate name"),
            ("DnsNames", "Covers these web addresses"),
            ("Thumbprint", "Fingerprint"),
            ("Expires", "Ends on"),
            ("HasPrivateKey", "Has secret key"),
            ("LastWrite", "Last changed"),
            ("Status", "What is wrong"),
            ("Names", "Covered names (list)"),
            ("HasNames", "Covers names?"));
    }

    private void ApplyRenewalColumns()
    {
        var renewalColumns = _easyMode && !_renewalTechnical.Checked ? SimpleRenewalColumns : PlainRenewalColumns;
        ApplyPlainColumns(_renewal, _renewalTechnical.Checked, renewalColumns,
            ("SiteName", "Website"),
            ("BindingInformation", "Web address in IIS"),
            ("HostName", "Web address"),
            ("ServedBy", "Certificate comes from"),
            ("Certificate", "Certificate name"),
            ("Expires", "Ends on"),
            ("DaysLeft", "Days left"),
            ("Due", "Needs renewal?"),
            ("ProbeExpiry", "Live certificate ends"),
            ("Verdict", "What to do"),
            ("Handoff", "New file waiting?"));
        ApplyPlainColumns(_handoffGrid, _renewalTechnical.Checked, PlainHandoffColumns,
            ("FileName", "File name"),
            ("HostName", "Web address"),
            ("Subject", "Certificate name"),
            ("Thumbprint", "Fingerprint"),
            ("Expires", "Ends on"),
            ("HasPrivateKey", "Has secret key"),
            ("LastWrite", "Last changed"),
            ("Status", "Problem"),
            ("Usable", "Good to use?"),
            ("FilePath", "Full file path"));
    }

    private void ApplyBackupColumns()
    {
        ApplyPlainColumns(_backups, _backupTechnical.Checked, PlainBackupColumns,
            ("CreatedDisplay", "When"),
            ("SiteDisplay", "Website"),
            ("BindingDisplay", "Web address"),
            ("ActionDisplay", "What changed"),
            ("SslFlagsDisplay", "Secure mode flags"),
            ("PreviousCertificate", "Certificate before"),
            ("MappingDisplay", "Windows mapping before"),
            ("RecordName", "Saved record file"),
            ("Restorable", "Can undo?"),
            ("FilePath", "Saved record file"),
            ("BackupVersion", "Record version"),
            ("CreatedLocal", "When (local time)"),
            ("CreatedUtc", "When (UTC)"),
            ("SiteName", "Website name"),
            ("SiteId", "Website number"),
            ("Protocol", "Protocol"),
            ("BindingInformation", "IIS address"),
            ("PreviousThumbprint", "Old certificate fingerprint"),
            ("PreviousStore", "Old certificate store"),
            ("SslFlags", "Secure mode flags"),
            ("Action", "Change type"),
            ("MappingKey", "Windows mapping key"),
            ("PreviousMappingThumbprint", "Windows mapping fingerprint"),
            ("PreviousMappingStore", "Windows mapping store"),
            ("PreviousMappingApplicationId", "Windows mapping app ID"),
            ("ConfigBackupPath", "Saved IIS settings file"));
        ApplyPlainColumns(_ccsSnapshots, _backupTechnical.Checked, PlainCcsSnapshotColumns,
            ("CreatedDisplay", "When"),
            ("ActionDisplay", "What changed"),
            ("StateDisplay", "Was the shared folder on?"),
            ("StorePathDisplay", "Shared folder"),
            ("IdentityDisplay", "Windows user"),
            ("PasswordDisplay", "Needs a password?"),
            ("SourceDisplay", "State source"),
            ("RecordName", "Saved record file"),
            ("FilePath", "Saved record file"),
            ("CreatedLocal", "When (local time)"),
            ("CreatedUtc", "When (UTC)"),
            ("Action", "Change type"),
            ("Availability", "State at the time"),
            ("StorePath", "Shared folder path"),
            ("IdentityName", "Windows user name"),
            ("HasSharePassword", "Had folder password"),
            ("HasPrivateKeyPassword", "Had certificate password"),
            ("Source", "State source"));
        ApplyPlainColumns(_ccsFileBackups, _backupTechnical.Checked, PlainCcsFileBackupColumns,
            ("CreatedDisplay", "When"),
            ("ActionDisplay", "What changed"),
            ("FileDisplay", "File"),
            ("PreviousDisplay", "Certificate before"),
            ("NewDisplay", "Certificate written"),
            ("StoreDisplay", "Shared folder"),
            ("RecordName", "Saved record file"),
            ("Restorable", "Can undo?"),
            ("FilePath", "Saved record file"),
            ("CreatedLocal", "When (local time)"),
            ("CreatedUtc", "When (UTC)"),
            ("Action", "Change type"),
            ("StorePath", "Shared folder path"),
            ("FileName", "File name"),
            ("PreviousThumbprint", "Old fingerprint"),
            ("PreviousExpiry", "Old certificate ends"),
            ("PreviousBackupPath", "Saved copy of old file"),
            ("NewThumbprint", "New fingerprint"),
            ("NewExpiry", "New certificate ends"),
            ("NewFileName", "New file name"));
    }

    private void ApplyFarmColumns() => ApplyPlainColumns(_farmGrid, _farmTechnical.Checked, PlainFarmColumns,
        ("ServerName", "Server"),
        ("SiteName", "Website"),
        ("BindingInformation", "Web address in IIS"),
        ("HostName", "Web address"),
        ("SslMode", "Secure mode"),
        ("CertificateThumbprint", "Certificate fingerprint"),
        ("CertificateExpiry", "Certificate ends"),
        ("CertificateStatus", "What is wrong"),
        ("CcsStatus", "Uses shared folder?"),
        ("Consistency", "Same on all servers?"),
        ("DirectTlsStatus", "Direct node TLS test"));

    /// <summary>Rewrites technical cell values into plain words for the advanced grids.</summary>
    private void FormatAdvancedCell(object? sender, DataGridViewCellFormattingEventArgs e)
    {
        if (sender is not DataGridView grid ||
            e.ColumnIndex < 0 || e.ColumnIndex >= grid.Columns.Count ||
            e.Value is not string text)
            return;

        var column = grid.Columns[e.ColumnIndex].Name;
        string? formatted = null;

        if (ReferenceEquals(grid, _mappings))
        {
            if (column == "Status") formatted = PlainMappingStatus(text);
            else if (column == "SslMode") formatted = PlainSslMode(text);
        }
        else if (ReferenceEquals(grid, _plainHttpGrid))
        {
            if (column == "Assessment") formatted = PlainAssessment(text);
            else if (column == "LiveCheck") formatted = PlainLiveCheck(text);
        }
        else if (ReferenceEquals(grid, _ccsBindings) && column == "Status")
        {
            formatted = PlainCcsResult(text);
        }
        else if (ReferenceEquals(grid, _ccsFiles))
        {
            if (column == "Naming") formatted = PlainCcsNaming(text);
            else if (column == "Status") formatted = string.IsNullOrWhiteSpace(text) ? "Looks good" : PlainCcsFileStatus(text);
        }
        else if (ReferenceEquals(grid, _renewal))
        {
            if (column == "DaysLeft") formatted = PlainDaysLeft(text);
            else if (column == "Due") formatted = text == "Unknown" ? "Not known" : text;
            else if (column == "Verdict") formatted = PlainRenewalVerdict(text);
            else if (column == "Handoff") formatted = PlainRenewalHandoff(text);
        }
        else if (ReferenceEquals(grid, _handoffGrid) && column == "Status")
        {
            formatted = PlainHandoffStatus(text);
        }
        else if (ReferenceEquals(grid, _backups))
        {
            if (column == "ActionDisplay") formatted = PlainBackupAction(text);
            else if (column == "Restorable") formatted = PlainUndoState(text);
        }
        else if (ReferenceEquals(grid, _ccsSnapshots))
        {
            if (column == "ActionDisplay") formatted = PlainSnapshotAction(text);
            else if (column == "StateDisplay") formatted = PlainSnapshotState(text);
            else if (column == "PasswordDisplay") formatted = PlainPasswordNeeded(text);
        }
        else if (ReferenceEquals(grid, _ccsFileBackups))
        {
            if (column == "ActionDisplay") formatted = PlainSnapshotAction(text);
            else if (column == "Restorable") formatted = PlainUndoState(text);
        }
        else if (ReferenceEquals(grid, _farmGrid))
        {
            if (column == "Consistency") formatted = PlainFarmConsistency(text);
            else if (column == "SslMode") formatted = PlainSslMode(text);
            else if (column == "CertificateStatus") formatted = PlainCertificateStatus(text);
            else if (column == "CcsStatus") formatted = PlainCcsUsage(text);
        }

        if (formatted is not null)
        {
            e.Value = formatted;
            e.FormattingApplied = true;
        }
    }

    private static string PlainMappingStatus(string status) =>
        status.StartsWith("Matched", StringComparison.Ordinal) ? "Matches IIS"
        : status.StartsWith("MISMATCH", StringComparison.OrdinalIgnoreCase) ? "Does not match IIS"
        : status.StartsWith("Orphan mapping", StringComparison.Ordinal) ? "Extra entry - no website uses it"
        : status.StartsWith("No HTTP.sys", StringComparison.Ordinal) ? "Windows has no entry for this website"
        : status.StartsWith("CCS:", StringComparison.Ordinal) ? "Uses the shared folder"
        : status;

    private static string PlainSslMode(string mode) => mode switch
    {
        "SNI" => "By website name (SNI)",
        "CCS + SNI" => "Shared folder + website name",
        "IP-based / no SNI" => "By IP address only",
        "IP-based" => "By IP address only",
        _ => mode
    };

    private static string PlainAssessment(string assessment) => assessment switch
    {
        "No HTTPS" => "No secure address",
        "Plain HTTP alongside HTTPS" => "Opens on HTTP and HTTPS",
        "Loopback only" => "Only on this computer",
        _ => assessment
    };

    private static string PlainLiveCheck(string value)
    {
        if (string.IsNullOrWhiteSpace(value)) return "Not checked yet";
        if (value.StartsWith("Redirects to HTTPS", StringComparison.Ordinal)) return "Sends visitors to HTTPS";
        if (value.StartsWith("Redirects to plain HTTP", StringComparison.Ordinal)) return "Sends visitors to plain HTTP";
        if (value.StartsWith("Redirects to another host", StringComparison.Ordinal)) return "Sends visitors to another website";
        if (value.StartsWith("Serves plain HTTP (sign-in required)", StringComparison.Ordinal)) return "Shows the page (asks for sign-in)";
        if (value.StartsWith("Serves plain HTTP", StringComparison.Ordinal)) return "Shows the page on plain HTTP";
        if (value.StartsWith("Answers 404", StringComparison.Ordinal)) return "Page not found";
        if (value.StartsWith("No answer", StringComparison.Ordinal)) return "No answer";
        return value;
    }

    private static string PlainBackupAction(string action) => action switch
    {
        "Certificate assignment" => "Certificate changed",
        "Create binding" => "Website address added",
        "Remove binding" => "Website address removed",
        _ => action
    };

    private static string PlainUndoState(string state)
    {
        if (state.StartsWith("Nothing to restore", StringComparison.Ordinal)) return "No - nothing to undo";
        if (state.StartsWith("Ready", StringComparison.Ordinal)) return "Yes";
        if (state.StartsWith("Missing cert in", StringComparison.Ordinal)) return "No - certificate is gone";
        if (state.StartsWith("Cert missing private key", StringComparison.Ordinal)) return "No - certificate has no secret key";
        return state;
    }

    private static string PlainSnapshotState(string state) => state switch
    {
        "Enabled" => "Yes",
        "Disabled" => "No",
        _ => state
    };

    private static string PlainPasswordNeeded(string passwords) =>
        passwords.Equals("none configured", StringComparison.OrdinalIgnoreCase)
            ? "No"
            : "Yes - " + passwords
                .Replace(" configured", "", StringComparison.OrdinalIgnoreCase)
                .Replace("share", "folder access", StringComparison.OrdinalIgnoreCase)
                .Replace("private key", "certificate key", StringComparison.OrdinalIgnoreCase);

    private static string PlainFarmConsistency(string consistency) =>
        consistency.StartsWith("DRIFT", StringComparison.OrdinalIgnoreCase) ? "No - differs between servers"
        : consistency.StartsWith("Present on", StringComparison.Ordinal)
            ? consistency.Replace("Present on", "On", StringComparison.Ordinal).Replace("server(s)", "servers", StringComparison.Ordinal)
            : consistency;

    private static string PlainCcsUsage(string status) => status switch
    {
        "Enabled" => "Yes",
        "Disabled" => "No",
        "" => "",
        "Unconfirmed" or "Unverified" => "Could not check",
        _ => status
    };

    private static string PlainCcsResult(string status)
    {
        if (status == "Resolved") return "Found";
        if (status.StartsWith("Resolved via wildcard", StringComparison.Ordinal)) return "Found (wildcard file)";
        if (status.StartsWith("Resolved:", StringComparison.Ordinal))
            return "Found, but " + PlainCcsFileStatus(status["Resolved:".Length..].Trim()).ToLowerInvariant();
        if (status.StartsWith("No file:", StringComparison.Ordinal)) return "The certificate file is missing";
        if (status.StartsWith("CCS state unconfirmed", StringComparison.OrdinalIgnoreCase) ||
            status.StartsWith("CCS unverified", StringComparison.OrdinalIgnoreCase))
            return "Could not check whether IIS uses the shared folder";
        if (status.StartsWith("Store folder not readable", StringComparison.OrdinalIgnoreCase))
            return "The shared folder cannot be read";
        return status.Replace("CCS", "shared folder", StringComparison.OrdinalIgnoreCase);
    }

    private static string PlainCcsNaming(string naming)
    {
        if (naming.StartsWith("Matches", StringComparison.Ordinal)) return "Yes";
        if (naming.StartsWith("Does not match:", StringComparison.Ordinal))
        {
            var expected = naming["Does not match:".Length..].Trim();
            if (expected.StartsWith("expected ", StringComparison.OrdinalIgnoreCase))
                expected = expected["expected ".Length..];
            return "No - should be " + expected;
        }
        if (naming.StartsWith("Does not match", StringComparison.Ordinal)) return "No";
        if (naming.StartsWith("Certificate has no DNS name", StringComparison.Ordinal))
            return "Certificate has no web address name";
        return naming;
    }

    private static string PlainCcsFileStatus(string status) =>
        string.IsNullOrWhiteSpace(status) ? "" : status
            .Replace("Password-protected PFX: contents not inspected", "Needs a password; contents not checked", StringComparison.OrdinalIgnoreCase)
            .Replace("Unreadable without the private-key password (or corrupt): ", "Cannot read (needs password or damaged): ", StringComparison.OrdinalIgnoreCase)
            .Replace("Unreadable: ", "Cannot read: ", StringComparison.OrdinalIgnoreCase)
            .Replace("no private key", "missing its secret key", StringComparison.OrdinalIgnoreCase)
            .Replace("PFX", "certificate file", StringComparison.OrdinalIgnoreCase);

    private static string PlainDaysLeft(string daysLeft)
    {
        if (string.IsNullOrWhiteSpace(daysLeft)) return "";
        if (daysLeft == "unknown") return "Not known";
        if (daysLeft == "expires today") return "Ends today";
        if (daysLeft.StartsWith("expired ", StringComparison.Ordinal))
            return "Expired " + daysLeft["expired ".Length..].Replace("day(s)", "days", StringComparison.Ordinal);
        return daysLeft;
    }

    private static string PlainRenewalVerdict(string verdict)
    {
        if (verdict.StartsWith("Expired", StringComparison.OrdinalIgnoreCase) ||
            verdict.StartsWith("IIS reports", StringComparison.OrdinalIgnoreCase) && verdict.Contains("expired", StringComparison.OrdinalIgnoreCase))
            return "Expired - renew now";
        if (verdict.StartsWith("Expires in", StringComparison.Ordinal) ||
            verdict.StartsWith("IIS reports", StringComparison.OrdinalIgnoreCase))
            return "Ends soon - renew now";
        if (verdict.EndsWith("day(s) remaining", StringComparison.Ordinal))
            return "OK - " + verdict.Replace("day(s)", "days", StringComparison.Ordinal);
        if (verdict.StartsWith("No expiry read", StringComparison.Ordinal))
            return "No end date found. Pick a certificate or check IIS.";
        if (verdict.StartsWith("The CCS store file", StringComparison.OrdinalIgnoreCase))
            return "The shared folder certificate file could not be found";
        return verdict.Replace("CCS store file", "shared folder file", StringComparison.OrdinalIgnoreCase)
            .Replace("day(s)", "days", StringComparison.OrdinalIgnoreCase);
    }

    private static string PlainRenewalHandoff(string handoff)
    {
        if (string.IsNullOrWhiteSpace(handoff) || handoff == "None") return "No";
        if (handoff.StartsWith("Ready:", StringComparison.Ordinal))
            return "Yes - " + handoff["Ready:".Length..].Trim().Replace("exp ", "ends ", StringComparison.Ordinal);
        if (handoff.StartsWith("Not usable:", StringComparison.Ordinal)) return "No - cannot use the file";
        return handoff;
    }

    private static string PlainHandoffStatus(string status) =>
        string.IsNullOrWhiteSpace(status) ? "Good to use" : status
            .Replace("Not opened: it needs a password, or it is not a readable PFX", "Needs a password, or is not a readable certificate file", StringComparison.OrdinalIgnoreCase)
            .Replace("Not opened: wrong password, or it is not a readable PFX", "Wrong password, or is not a readable certificate file", StringComparison.OrdinalIgnoreCase)
            .Replace("Unreadable PFX: ", "Cannot read the certificate file: ", StringComparison.OrdinalIgnoreCase)
            .Replace("No private key", "Missing its secret key", StringComparison.OrdinalIgnoreCase)
            .Replace("PFX", "certificate file", StringComparison.OrdinalIgnoreCase);

    private static string PlainSnapshotAction(string action)
    {
        if (string.IsNullOrWhiteSpace(action)) return "";
        var text = action
            .Replace("CCS settings", "shared folder settings", StringComparison.OrdinalIgnoreCase)
            .Replace("CCS", "shared folder", StringComparison.OrdinalIgnoreCase)
            .Replace("reconfiguring", "changing", StringComparison.OrdinalIgnoreCase);
        return text.StartsWith("before ", StringComparison.OrdinalIgnoreCase) ? "Saved before " + text[7..] : text;
    }

    /// <summary>Plain summary of the shared certificate folder, shown above its grids.</summary>
    private static string DescribeCcsPlain(
        CcsState state,
        IReadOnlyList<CcsCertificateFile> files,
        IReadOnlyList<CcsBindingResolution> rows)
    {
        var text = state.Availability switch
        {
            CcsAvailability.Enabled => "The shared certificate folder is on.",
            CcsAvailability.Disabled => "The shared certificate folder is off.",
            _ => "MICRO could not confirm whether the shared certificate folder is on."
        };
        if (state.StorePath.Length > 0) text += $" Folder: {state.StorePath}.";
        if (state.StoreReadable) text += $" {files.Count} certificate file(s) in the folder.";
        if (rows.Count > 0)
            text += $" {rows.Count} website(s) use it; {rows.Count(r => r.Ok)} found their certificate file.";
        else if (files.Count > 0)
            text += " No website uses this folder yet.";
        if (state.Warnings.Count > 0) text += $" {state.Warnings.Count} warning(s) need a look.";
        return text;
    }
}
