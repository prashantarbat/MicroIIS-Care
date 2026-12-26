using System.Security.Cryptography.X509Certificates;
using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;
using MicronIISSSLManager.UI;

namespace MicronIISSSLManager;

public sealed partial class MainForm
{
    private readonly IisSiteMigrationService _siteMigration = new();
    private readonly DataGridView _bindings = new();
    private readonly DataGridView _certificates = new();
    private readonly DataGridView _mappings = new();
    private TextBox _bindFilter = null!;
    private TextBox _certFilter = null!;
    private readonly CheckBox _certUnusedOnly = new() { Text = "Unused / expired only", AutoSize = true };
    private TextBox _mapFilter = null!;
    private readonly CheckBox _hideDevHttpSys = new() { Text = "Hide test sites (ports 44300–44399)", AutoSize = true };
    private readonly CheckBox _httpSysIssuesOnly = new() { Text = "Problems only", AutoSize = true };
    private readonly Label _mappingState = new();
    private readonly Button _certDetails = new();
    private readonly ToolStripMenuItem _removeUnusedCert = new();
    private readonly ToolStripMenuItem _cleanAllExpiredCerts = new();
    private readonly ToolStripMenuItem _assignMatchingSites = new();
    private readonly ToolStripMenuItem _checkAllRevocation = new();
    private readonly ToolStripMenuItem _openCsrCerts = new();
    private readonly ToolStripMenuItem _createSelfSignedCert = new();
    private readonly ToolStripMenuItem _convertSslMode = new();
    private readonly ToolStripMenuItem _restartSite = new();
    private readonly ToolStripMenuItem _auditProtocols = new();
    private readonly ToolStripMenuItem _hardenTls = new();
    private readonly Button _assignFromTab = new();
    private readonly Button _addBinding = new();
    private readonly ToolStripMenuItem _removeBinding = new();
    private readonly CheckBox _bindTechnical = new() { Text = "Show technical columns", AutoSize = true };
    private readonly CheckBox _certTechnical = new() { Text = "Show technical columns", AutoSize = true };
    private static readonly string[] PlainBindingColumns =
        ["SiteName", "HostName", "CertificateExpiry", "CertificateStatus", "LiveTls"];
    private static readonly string[] PlainCertificateColumns =
        ["Subject", "DnsNames", "NotAfter", "Usage", "UsedBy"];
    private readonly Label _bindingHint = new();
    private readonly SiteBindingService _siteBindings = new();
    private readonly Button _syncHttpSys = new();
    private readonly ToolStripMenuItem _deleteOrphanMapping = new();
    private readonly DataGridView _plainHttpGrid = new();
    private readonly Label _coverageState = new();
    private readonly Button _checkEndpoints = new() { Text = "Check endpoints" };
    private TextBox _coverageFilter = null!;
    private IReadOnlyList<PlainHttpEndpointRow> _coverageRows = Array.Empty<PlainHttpEndpointRow>();
    private readonly Dictionary<string, (string Text, DateTime CheckedAt)> _coverageChecks =
        new(StringComparer.OrdinalIgnoreCase);

    private void BuildBindingsTab()
    {
        _bindTab.Padding = new Padding(4);
        var bindState = new Label
        {
            Text = "This list comes from IIS, the web server program on this computer. Pick a row to see what to do. Right-click a row for more options."
        };
        var bindBanner = GridHelper.CreateBanner(bindState);
        var bindFilterBar = GridHelper.CreateFilterBar("Search by website name or web address…", out _bindFilter, _bindTechnical);
        _bindFilter.TextChanged += (_, _) => ApplyBindingsFilter();
        _bindTechnical.CheckedChanged += (_, _) => ApplyBindingsFilter();
        GridHelper.Configure(_bindings);
        _bindings.CellFormatting += (_, e) =>
        {
            if (e.ColumnIndex < 0 || e.ColumnIndex >= _bindings.Columns.Count || e.Value is not string text)
                return;
            var column = _bindings.Columns[e.ColumnIndex].Name;
            if (column == "HostName")
            {
                e.Value = string.IsNullOrWhiteSpace(text) ? "(any web address)" : text;
                e.FormattingApplied = true;
            }
            else if (column == "CertificateStatus")
            {
                e.Value = PlainCertificateStatus(text);
                e.FormattingApplied = true;
            }
            else if (column == "LiveTls")
            {
                e.Value = PlainTlsResult(text);
                e.FormattingApplied = true;
            }
        };
        GridHelper.AttachRowTone<BindingRecord>(_bindings, b =>
            IisService.IsBindingCritical(b)
                ? RowTone.Bad
                : IisService.IsBindingWarning(b)
                    ? RowTone.Warn
                    : b.LiveTls.StartsWith("Verified", StringComparison.Ordinal)
                        ? RowTone.Good
                        : RowTone.Normal);
        GridHelper.AttachEmptyState(_bindings, () =>
            string.IsNullOrWhiteSpace(_bindFilter.Text)
                ? (_iisDiscoveryAvailable
                    ? "No secure websites were found yet.\n\nClick 'Add address…' below to add one, or click 'Check again' at the top."
                    : "Your websites could not be read yet.\n\nClick 'Check again' at the top, or 'Restart as admin' if Windows asks for more permission.")
                : "No websites match your search.\n\nClick 'Clear' or press Esc to show all websites.");

        _bindingHint.Text = "Tip: Pick any website above to see what to do next, or double-click a row to see its certificate.";
        _bindingHint.ForeColor = Color.FromArgb(51, 65, 85);
        var bindingHintBanner = GridHelper.CreateBanner(_bindingHint, shaded: true);
        _bindings.SelectionChanged += (_, _) => UpdateSelectedBindingHint();
        _bindings.DataSourceChanged += (_, _) => UpdateSelectedBindingHint();

        _assignFromTab.Text = "Choose a certificate…"; _assignFromTab.Click += (_, _) => AssignSelected();
        _addBinding.Text = "Add address…"; _addBinding.Click += (_, _) => AddBinding();
        var bindDetailsBtn = new Button { Text = "Certificate details…" }; bindDetailsBtn.Click += (_, _) => InspectSelectedBindingCert();

        _restartSite.Text = "Restart this website…"; _restartSite.Click += (_, _) => RestartSelectedSite();
        _convertSslMode.Text = "Change the secure mode (advanced)…"; _convertSslMode.Click += (_, _) => ConvertSelectedSslMode();
        _auditProtocols.Text = "Check for old TLS versions…"; _auditProtocols.Click += (_, _) => AuditSelectedBindingTls();
        _checkAllRevocation.Text = "Check all chains online (CRL/OCSP)…"; _checkAllRevocation.Click += (_, _) => CheckAllRevocationOnline();
        _hardenTls.Text = "Harden TLS for the whole server…"; _hardenTls.Click += (_, _) => OpenTlsHardening();
        _removeBinding.Text = "Remove this address…"; _removeBinding.Click += (_, _) => RemoveSelectedBinding();
        var bindExportBtn = new Button { Text = "Export CSV…" }; bindExportBtn.Click += (_, _) => GridHelper.ExportGridToCsv(_bindings, this, $"Websites-{Environment.MachineName}-{DateTime.Now:yyyyMMdd-HHmm}.csv");
        var snapshotItem = new ToolStripMenuItem("Export Whole Website Snapshot (.zip)…");
        snapshotItem.Click += async (_, _) => await ExportSelectedWebsiteSnapshotAsync();
        var restoreSnapshotItem = new ToolStripMenuItem("Restore / Clone Website Snapshot (.zip)…");
        restoreSnapshotItem.Click += (_, _) => OpenRestoreSnapshotDialog();
        var bindMoreBtn = CreateMoreToolsButton(
            _restartSite, _convertSslMode, _auditProtocols, _checkAllRevocation, _hardenTls, snapshotItem, restoreSnapshotItem, new ToolStripSeparator(), _removeBinding);

        var bindBar = GridHelper.CreateActionFlowBar(
            DockStyle.Bottom, FlowDirection.RightToLeft,
            _assignFromTab, bindDetailsBtn, _addBinding, bindExportBtn, bindMoreBtn);
        GridHelper.StylePrimaryButton(_assignFromTab, minWidth: 170);
        _toolTip.SetToolTip(_assignFromTab, "Pick a certificate for the selected website (a backup is saved first)");
        _toolTip.SetToolTip(_addBinding, "Add a new web address to a website");
        _toolTip.SetToolTip(bindMoreBtn, "More options for the selected website");
        _toolTip.SetToolTip(bindDetailsBtn, "See the full details of this website's certificate");
        var bindHeader = GridHelper.CreatePageHeader(
            "My websites",
            "Every website on this server that uses a secure address (HTTPS). Green is good. Pick a row, then use a button below to fix a problem.");
        _bindTab.Controls.Add(_bindings);
        _bindTab.Controls.Add(bindFilterBar);
        _bindTab.Controls.Add(bindBanner);
        _bindTab.Controls.Add(bindHeader);
        _bindTab.Controls.Add(bindingHintBanner);
        _bindTab.Controls.Add(bindBar);
    }

    private void UpdateSelectedBindingHint()
    {
        if (SelectedBinding() is not { } b)
        {
            _bindingHint.Text = "Tip: Pick any website above to see what to do next, or double-click a row to see its certificate.";
            _bindingHint.ForeColor = Color.FromArgb(51, 65, 85);
            return;
        }

        var isCcs = (b.SslFlags & 2) != 0;
        if (isCcs)
        {
            _bindingHint.Text = $"'{b.SiteName}' ({b.DisplayHost}) uses the shared certificate folder. Manage its file under 'Shared folder' (advanced), or click 'Test websites now' at the top.";
            _bindingHint.ForeColor = Color.FromArgb(51, 65, 85);
        }
        else if (IisService.IsBindingCritical(b))
        {
            _bindingHint.Text = $"Next step for '{b.SiteName}' ({b.DisplayHost}): {PlainCertificateStatus(b.CertificateStatus)}. Click 'Choose a certificate…' below to pick a working certificate, or 'Fix a problem…' at the top.";
            _bindingHint.ForeColor = Color.FromArgb(153, 27, 27);
        }
        else if (IisService.IsBindingWarning(b))
        {
            _bindingHint.Text = $"Look soon at '{b.SiteName}' ({b.DisplayHost}): {PlainCertificateStatus(b.CertificateStatus)}. Click 'Choose a certificate…' to replace it, or 'Test websites now' at the top.";
            _bindingHint.ForeColor = Color.FromArgb(146, 64, 14);
        }
        else
        {
            _bindingHint.Text = $"All good: '{b.SiteName}' ({b.DisplayHost}) uses a valid certificate that ends on {b.CertificateExpiry}. Click 'Test websites now' at the top to check it.";
            _bindingHint.ForeColor = Color.FromArgb(22, 101, 52);
        }
    }

    private void BuildCertificatesTab()
    {
        _certTab.Padding = new Padding(4);
        _certUnusedOnly.Checked = _settings.UnusedExpiredCertsOnly;
        var certFilterBar = GridHelper.CreateFilterBar("Search by certificate name or web address…", out _certFilter, _certUnusedOnly, _certTechnical);
        _certFilter.TextChanged += (_, _) => ApplyCertificatesFilter();
        _certUnusedOnly.CheckedChanged += (_, _) => { SaveFilterPreferences(); ApplyCertificatesFilter(); };
        _certTechnical.CheckedChanged += (_, _) => ApplyCertificatesFilter();
        GridHelper.Configure(_certificates);
        _certificates.CellFormatting += (_, e) =>
        {
            if (e.ColumnIndex < 0 || e.ColumnIndex >= _certificates.Columns.Count || e.Value is not string text)
                return;
            if (_certificates.Columns[e.ColumnIndex].Name == "Usage")
            {
                e.Value = PlainUsage(text);
                e.FormattingApplied = true;
            }
        };
        GridHelper.AttachEmptyState(_certificates, () =>
            _certUnusedOnly.Checked
                ? "No unused or expired certificates were found.\n\nUntick 'Unused / expired only' above to see all certificates on this computer."
                : string.IsNullOrWhiteSpace(_certFilter.Text)
                    ? "No certificates were found on this computer.\n\nClick 'Add certificate file…' at the top to add one."
                    : "No certificates match your search.\n\nClick 'Clear' or press Esc to show all certificates.");
        GridHelper.AttachRowTone<CertificateHygieneRow>(_certificates, c =>
            c.Usage.Contains("EXPIRED", StringComparison.OrdinalIgnoreCase) ? RowTone.Bad
            : c.IsExpired || c.Usage.StartsWith("Superseded", StringComparison.Ordinal) || c.Usage == "Unused" ? RowTone.Warn
            : RowTone.Good);
        _removeUnusedCert.Text = "Remove an unused certificate…"; _removeUnusedCert.Click += (_, _) => RemoveSelectedUnusedCert();
        _cleanAllExpiredCerts.Text = "Clean up ALL expired unused certificates…"; _cleanAllExpiredCerts.Click += (_, _) => CleanAllExpiredUnusedCerts();
        _assignMatchingSites.Text = "Put on all matching websites…"; _assignMatchingSites.Click += (_, _) => AssignSelectedCertToMatchingSites();
        _certDetails.Text = "Certificate details…"; _certDetails.Click += (_, _) => InspectSelectedMachineCert();
        _createSelfSignedCert.Text = "Make a test certificate (advanced)…"; _createSelfSignedCert.Click += (_, _) => OpenCreateSelfSignedDialog();
        _openCsrCerts.Text = "Ask a provider for a new certificate (advanced)…"; _openCsrCerts.Click += (_, _) => OpenCsrDialog();
        var certMoreBtn = CreateMoreToolsButton(
            _assignMatchingSites, _openCsrCerts, _createSelfSignedCert, new ToolStripSeparator(), _removeUnusedCert, _cleanAllExpiredCerts);
        var addCertFileBtn = new Button { Text = "Add certificate file…" };
        addCertFileBtn.Click += (_, _) => ImportPfx();
        var certExportBtn = new Button { Text = "Export CSV…" }; certExportBtn.Click += (_, _) => GridHelper.ExportGridToCsv(_certificates, this, $"Certificates-{Environment.MachineName}-{DateTime.Now:yyyyMMdd-HHmm}.csv");
        var certBar = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, _certDetails, addCertFileBtn, certExportBtn, certMoreBtn);
        GridHelper.StylePrimaryButton(_certDetails, minWidth: 170);
        _toolTip.SetToolTip(_certDetails, "See the full details of the selected certificate");
        _toolTip.SetToolTip(addCertFileBtn, "Add a certificate file (.pfx) to this computer");
        _toolTip.SetToolTip(certMoreBtn, "More certificate options for IT staff");
        var certHeader = GridHelper.CreatePageHeader(
            "My certificates",
            "The certificates on this computer. A certificate proves a website is really yours and keeps visitor data private.");
        _certTab.Controls.Add(_certificates);
        _certTab.Controls.Add(certFilterBar);
        _certTab.Controls.Add(certHeader);
        _certTab.Controls.Add(certBar);
    }

    /// <summary>Builds the "More tools…" button that opens a small menu of advanced actions.</summary>
    private static Button CreateMoreToolsButton(params ToolStripItem[] items)
    {
        var menu = new ContextMenuStrip();
        menu.Items.AddRange(items);
        var button = new Button { Text = "More tools… \u25BE" };
        GridHelper.StyleButton(button, minWidth: 130);
        button.Click += (_, _) => menu.Show(button, new Point(0, button.Height));
        button.Disposed += (_, _) => menu.Dispose();
        return button;
    }

    /// <summary>Renames the website grid columns to plain words and hides technical columns by default.</summary>
    private void ApplyBindingColumns() => ApplyPlainColumns(_bindings, _bindTechnical.Checked, PlainBindingColumns,
        ("SiteName", "Website"),
        ("SiteId", "Site number"),
        ("BindingInformation", "Server address"),
        ("IpAddress", "IP address"),
        ("Port", "Port"),
        ("HostName", "Web address"),
        ("SslFlags", "Secure mode flags"),
        ("SslMode", "Secure mode"),
        ("CertificateThumbprint", "Certificate fingerprint"),
        ("CertificateStore", "Certificate store"),
        ("CertificateSubject", "Certificate name"),
        ("CertificateExpiry", "Certificate ends"),
        ("CertificateStatus", "What is wrong"),
        ("LiveTls", "Works?"),
        ("LiveTlsServed", "Certificate sent out"),
        ("LiveTlsHostMatch", "Name matches"),
        ("LiveTlsChainStatus", "Trust check"),
        ("LiveTlsExpiry", "Sent certificate ends"),
        ("LiveTlsIssuer", "Issued by"));

    /// <summary>Renames the certificate grid columns to plain words and hides technical columns by default.</summary>
    private void ApplyCertificateColumns() => ApplyPlainColumns(_certificates, _certTechnical.Checked, PlainCertificateColumns,
        ("Thumbprint", "Fingerprint"),
        ("Subject", "Certificate name"),
        ("Issuer", "Issued by"),
        ("NotAfter", "Ends on"),
        ("DnsNames", "Covers these web addresses"),
        ("HasPrivateKey", "Has secret key"),
        ("ChainStatus", "Trust check"),
        ("StoreName", "Store"),
        ("Usage", "Is it used?"),
        ("UsedBy", "Used by"));

    private static void ResizePlainGrid(DataGridView grid)
    {
        grid.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.None;
        grid.AutoResizeColumns(DataGridViewAutoSizeColumnsMode.DisplayedCells);
        foreach (DataGridViewColumn col in grid.Columns)
        {
            if (col.Visible)
                col.Width = Math.Clamp(col.Width, 68, 420);
        }
    }

    private static string PlainCertificateStatus(string status)
    {
        if (string.IsNullOrWhiteSpace(status)) return "Not checked yet";
        if (status.Equals("Present", StringComparison.OrdinalIgnoreCase)) return "Looks good";
        if (status.Equals("Missing from store", StringComparison.OrdinalIgnoreCase)) return "Certificate is missing";
        var parts = status
            .Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Select(part =>
                part.StartsWith("Expires within", StringComparison.OrdinalIgnoreCase) ? part.Replace("Expires within", "Ends within", StringComparison.OrdinalIgnoreCase)
                : part.Contains("No private key", StringComparison.OrdinalIgnoreCase) ? "Missing its secret key"
                : part.Contains("Host mismatch", StringComparison.OrdinalIgnoreCase) ? "Wrong web address"
                : part.Contains("Expired", StringComparison.OrdinalIgnoreCase) ? "Expired"
                : part);
        return string.Join("; ", parts);
    }

    private static string PlainTlsResult(string value)
    {
        if (string.IsNullOrWhiteSpace(value)) return "Not tested yet";
        if (value.StartsWith("Verified", StringComparison.OrdinalIgnoreCase)) return "Works";
        if (value.StartsWith("Failed", StringComparison.OrdinalIgnoreCase)) return "Does not work";
        return value;
    }

    private static string PlainUsage(string usage)
    {
        if (string.IsNullOrWhiteSpace(usage)) return "";
        if (usage.StartsWith("In use", StringComparison.OrdinalIgnoreCase)) return "Yes";
        if (usage.Contains("Superseded", StringComparison.OrdinalIgnoreCase)) return "No - replaced by a newer one";
        if (usage.Contains("EXPIRED", StringComparison.OrdinalIgnoreCase)) return "No - expired";
        if (usage.StartsWith("Unused", StringComparison.OrdinalIgnoreCase)) return "No";
        return usage;
    }

    private void BuildCoverageTab()
    {
        _coverageTab.Padding = new Padding(4);
        _coverageState.Text = "Unsafe web addresses have not been checked yet.";
        _coverageState.Cursor = Cursors.Hand;
        _coverageState.Click += (_, _) => ShowFullText("Unsafe web addresses", _coverageState.Text);
        var coverageBanner = GridHelper.CreateBanner(_coverageState);
        var coverageFilterBar = GridHelper.CreateFilterBar(
            "Search by website, web address, or problem…", out _coverageFilter, _coverageTechnical);
        _coverageFilter.TextChanged += (_, _) => ApplyCoverageFilter();
        _coverageTechnical.CheckedChanged += (_, _) => ApplyCoverageFilter();
        GridHelper.Configure(_plainHttpGrid);
        _plainHttpGrid.CellFormatting += FormatAdvancedCell;
        GridHelper.AttachEmptyState(_plainHttpGrid, () =>
            string.IsNullOrWhiteSpace(_coverageFilter.Text)
                ? "No unsafe addresses were found.\n\nEvery website uses a secure address (HTTPS), or has no web address yet."
                : "No addresses match your search.\n\nClick 'Clear' or press Esc to show all addresses.");
        GridHelper.AttachRowTone<PlainHttpEndpointRow>(_plainHttpGrid, r =>
            r.Assessment == "No HTTPS" ? RowTone.Bad
            : r.Assessment == "Plain HTTP alongside HTTPS" ? RowTone.Warn
            : RowTone.Normal);
        var openIis = new ToolStripMenuItem("Open IIS Manager…");
        openIis.Click += (_, _) => OpenIisManager();
        var applyPolicy = new Button { Text = "Send visitors to the secure address…" };
        applyPolicy.Click += (_, _) => ApplyHttpsPolicyToSelectedSite();
        var restorePolicy = new ToolStripMenuItem("Undo web.config change…");
        restorePolicy.Click += (_, _) => RestoreHttpsPolicy();
        var coverageMoreBtn = CreateMoreToolsButton(restorePolicy, openIis);
        var coverageExportBtn = new Button { Text = "Export CSV…" }; coverageExportBtn.Click += (_, _) => GridHelper.ExportGridToCsv(_plainHttpGrid, this, $"HTTP-Coverage-{Environment.MachineName}-{DateTime.Now:yyyyMMdd-HHmm}.csv");
        _checkEndpoints.Text = "Check addresses now";
        _checkEndpoints.Click += (_, _) => CheckCoverageEndpoints();
        var coverageBar = GridHelper.CreateActionFlowBar(
            DockStyle.Bottom, FlowDirection.RightToLeft, applyPolicy, _checkEndpoints, coverageExportBtn, coverageMoreBtn);
        GridHelper.StylePrimaryButton(applyPolicy, minWidth: 245);
        _toolTip.SetToolTip(applyPolicy, "Adds a rule to the website settings that sends HTTP visitors to the secure address. It also turns on HSTS (a browser security header).");
        _toolTip.SetToolTip(_checkEndpoints, "Visits each unsafe address to see what it sends back");
        _toolTip.SetToolTip(coverageMoreBtn, "More options for staff");
        var coverageHeader = GridHelper.CreatePageHeader(
            "Unsafe web addresses (advanced)",
            "Websites that still open on an unsafe address. Browsers warn visitors when a site has no secure address.");
        _coverageTab.Controls.Add(_plainHttpGrid);
        _coverageTab.Controls.Add(coverageFilterBar);
        _coverageTab.Controls.Add(coverageBanner);
        _coverageTab.Controls.Add(coverageHeader);
        _coverageTab.Controls.Add(coverageBar);
    }

    private async void CheckCoverageEndpoints()
    {
        if (_coverageRows.Count == 0)
        {
            Notify("There are no plain HTTP endpoints to check.", "Nothing to check");
            return;
        }

        _checkEndpoints.Enabled = false;
        _checkEndpoints.Text = "Checking addresses…";
        var answered = 0;
        try
        {
            foreach (var row in _coverageRows)
            {
                row.LiveCheck = await PlainHttpProbeService.CheckAsync(row.Endpoint);
                var checkedAt = DateTime.Now;
                row.CheckedText = checkedAt.ToString("yyyy-MM-dd HH:mm");
                _coverageChecks[row.Endpoint] = (row.LiveCheck, checkedAt);
                if (!row.LiveCheck.StartsWith("No answer", StringComparison.Ordinal))
                    answered++;
            }
            ApplyCoverageFilter();
            RefreshHealthFindings();
            UpdateDashboard();
            _status.Text = $"Checked {_coverageRows.Count} plain HTTP endpoint(s); {answered} answered. " +
                           "Sites that redirect to HTTPS no longer count as warnings.";
        }
        finally
        {
            _checkEndpoints.Text = "Check addresses now";
            _checkEndpoints.Enabled = true;
        }
    }

    /// <summary>
    /// Puts the last live check back on freshly read rows, so Refresh IIS does not throw away a
    /// result the user already paid for. The checked time is shown per row.
    /// </summary>
    private void ReapplyCoverageChecks()
    {
        foreach (var row in _coverageRows)
        {
            if (_coverageChecks.TryGetValue(row.Endpoint, out var cached))
            {
                row.LiveCheck = cached.Text;
                row.CheckedText = cached.CheckedAt.ToString("yyyy-MM-dd HH:mm");
            }
        }

        var current = _coverageRows.Select(r => r.Endpoint).ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var key in _coverageChecks.Keys.Where(k => !current.Contains(k)).ToList())
            _coverageChecks.Remove(key);
    }

    /// <summary>
    /// Opens the web.config change for the selected endpoint's site. The site root path comes from
    /// discovery, so every row of the same site points at the same file.
    /// </summary>
    private void ApplyHttpsPolicyToSelectedSite()
    {
        if (_plainHttpGrid.SelectedRows.Count == 0 ||
            _plainHttpGrid.SelectedRows[0].DataBoundItem is not PlainHttpEndpointRow row)
        {
            Notify("Select a plain HTTP endpoint first. Its website decides which web.config is changed.",
                "HSTS and HTTPS redirect");
            return;
        }

        using var dlg = new HttpsPolicyDialog(
            row.SiteName,
            row.PhysicalPath,
            IsAdministrator(),
            _settings.BackupFolder,
            (action, target, detail, ok, verification) =>
                ChangeJournalService.Record(action, target, detail, verification, ok));

        dlg.ShowDialog(this);

        if (!dlg.Changed) return;

        _status.Text = $"web.config updated for {row.SiteName}. Restart the site or recycle its application pool, then check the endpoint again.";
        _coverageState.Text = HttpsCoverageService.Summarize(_coverageRows);
    }

    /// <summary>
    /// Lists the recorded web.config backups for the selected endpoint's site and lets the
    /// operator put one back. The restore writes the file and hashes it again.
    /// </summary>
    private void RestoreHttpsPolicy()
    {
        if (_plainHttpGrid.SelectedRows.Count == 0 ||
            _plainHttpGrid.SelectedRows[0].DataBoundItem is not PlainHttpEndpointRow row)
        {
            Notify("Select a plain HTTP endpoint first. Its website decides which web.config is restored.",
                "Restore web.config");
            return;
        }

        if (row.PhysicalPath.Length == 0)
        {
            Notify("The website folder is not known, so its web.config cannot be found. Click 'Check again' at the top first.",
                "Restore web.config");
            return;
        }

        var webConfigPath = Path.Combine(row.PhysicalPath, "web.config");
        using var dlg = new WebConfigRestoreDialog(
            row.SiteName,
            webConfigPath,
            _settings.BackupFolder,
            IsAdministrator(),
            (action, target, detail, ok, verification) =>
                ChangeJournalService.Record(action, target, detail, verification, ok));

        dlg.ShowDialog(this);

        if (!dlg.Restored) return;

        _status.Text = $"web.config restored for {row.SiteName}. Restart the site or recycle its application pool.";
    }

    private void OpenIisManager()
    {
        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("inetmgr.exe")
            {
                UseShellExecute = true
            });
        }
        catch (Exception ex)
        {
            Notify($"IIS Manager could not be opened: {ex.Message}", "Open IIS Manager");
        }
    }

    private void BuildMappingsTab()
    {
        _mapTab.Padding = new Padding(4);
        _mappingState.Text = "The list Windows uses for secure websites has not been checked yet.";
        _mappingState.Cursor = Cursors.Hand;
        _mappingState.Click += (_, _) => ShowFullText("What visitors see", _mappingState.Text);
        var mapBanner = GridHelper.CreateBanner(_mappingState);
        _hideDevHttpSys.Checked = _settings.HideDevHttpSysPorts;
        _httpSysIssuesOnly.Checked = _settings.HttpSysIssuesOnly;
        var mapFilterBar = GridHelper.CreateFilterBar("Search by website, certificate, or result…", out _mapFilter, _mapTechnical, _hideDevHttpSys, _httpSysIssuesOnly);
        _mapFilter.TextChanged += (_, _) => ApplyMappingsFilter();
        _mapTechnical.CheckedChanged += (_, _) => ApplyMappingsFilter();
        _hideDevHttpSys.CheckedChanged += (_, _) => { SaveFilterPreferences(); ApplyMappingsFilter(); };
        _httpSysIssuesOnly.CheckedChanged += (_, _) => { SaveFilterPreferences(); ApplyMappingsFilter(); };
        GridHelper.Configure(_mappings);
        _mappings.CellFormatting += FormatAdvancedCell;
        GridHelper.AttachEmptyState(_mappings, () =>
            _httpSysIssuesOnly.Checked
                ? "No problems were found.\n\nUntick 'Problems only' above to see every address."
                : string.IsNullOrWhiteSpace(_mapFilter.Text)
                    ? "No secure addresses were read from Windows yet.\n\nClick 'Check again' at the top."
                    : "No addresses match your search.\n\nClick 'Clear' or press Esc to show all addresses.");
        GridHelper.AttachRowTone<SslMappingRow>(_mappings, m =>
            m.Status.StartsWith("MISMATCH", StringComparison.OrdinalIgnoreCase) || m.Status.StartsWith("No HTTP.sys", StringComparison.OrdinalIgnoreCase)
                ? RowTone.Bad
                : SslMappingReconciler.IsIssue(m) ? RowTone.Warn
                : RowTone.Good);
        _syncHttpSys.Text = "Make Windows match IIS…"; _syncHttpSys.Click += (_, _) => SyncSelectedHttpSysMapping();
        _deleteOrphanMapping.Text = "Remove this extra entry…"; _deleteOrphanMapping.Click += (_, _) => DeleteSelectedOrphanMapping();
        var mapExportBtn = new Button { Text = "Export CSV…" }; mapExportBtn.Click += (_, _) => GridHelper.ExportGridToCsv(_mappings, this, $"Windows-SSL-Mappings-{Environment.MachineName}-{DateTime.Now:yyyyMMdd-HHmm}.csv");
        var mapMoreBtn = CreateMoreToolsButton(_deleteOrphanMapping);
        var mapBar = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, _syncHttpSys, mapExportBtn, mapMoreBtn);
        GridHelper.StylePrimaryButton(_syncHttpSys, minWidth: 190);
        _toolTip.SetToolTip(_syncHttpSys, "Copies the certificate from the IIS website to the Windows entry that visitors use");
        _toolTip.SetToolTip(mapMoreBtn, "More options for the selected entry");
        var mapHeader = GridHelper.CreatePageHeader(
            "What visitors see (advanced)",
            "The certificates Windows really sends to visitors. This should match what IIS says. Rows that do not match show in red.");
        _mapTab.Controls.Add(_mappings);
        _mapTab.Controls.Add(mapFilterBar);
        _mapTab.Controls.Add(mapBanner);
        _mapTab.Controls.Add(mapHeader);
        _mapTab.Controls.Add(mapBar);
    }

    private async void ImportPfx()
    {
        if (!CanChangeBinding()) return;

        using var dialog = new OpenFileDialog
        {
            Filter = "PFX / PKCS#12 (*.pfx;*.p12)|*.pfx;*.p12",
            Title = "Select certificate PFX"
        };
        if (dialog.ShowDialog(this) != DialogResult.OK) return;

        using var passwordForm = new SecurePasswordDialog();
        if (passwordForm.ShowDialog(this) != DialogResult.OK) return;

        using var pwd = passwordForm.Password;
        var path = dialog.FileName;

        try
        {
            _status.Text = "Adding the certificate file to this computer…";
            var imported = await Task.Run(() =>
            {
                using var cert = X509CertificateLoader.LoadPkcs12FromFile(
                    path,
                    PfxFile.Reveal(pwd),
                    X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.PersistKeySet);

                if (!cert.HasPrivateKey)
                    throw new InvalidOperationException("The selected PFX does not contain a private key.");

                using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
                store.Open(OpenFlags.ReadWrite);
                store.Add(cert);
                return (cert.Subject, Thumbprint: cert.Thumbprint ?? "");
            });

            if (IsDisposed) return;

            Notify($"Imported certificate:\n{imported.Subject}\nThumbprint: {imported.Thumbprint}", "Import complete");
            RefreshData();
        }
        catch (Exception ex)
        {
            if (IsDisposed) return;
            MessageBox.Show(this, ex.Message, "PFX import failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private async void AssignSelected()
    {
        if (!CanChangeBinding()) return;

        if (SelectedBinding() is not { } binding)
        {
            Notify("Select an HTTPS binding first.", "Nothing selected");
            return;
        }

        if ((binding.SslFlags & 2) != 0)
        {
            Refuse(
                "This website address uses the shared certificate folder. Manage its file on the Shared folder tab, or change the secure mode first.",
                "Shared folder address");
            return;
        }

        var certs = await Task.Run(() => _certs.GetMachineCertificates());
        if (IsDisposed) return;

        using var picker = new SmartCertificatePicker(binding, certs, _certs);
        if (picker.ShowDialog(this) != DialogResult.OK || picker.SelectedCertificate is not { } selected)
        {
            if (picker.ImportedNewCertificate)
                RefreshData();
            return;
        }

        using var cert = IisService.FindCertificate(selected.Thumbprint, selected.StoreName);
        if (cert is null)
        {
            Refuse("Certificate is no longer present in LocalMachine store.", "Not found");
            return;
        }

        var errors = new List<string>();
        if (!cert.HasPrivateKey) errors.Add("Private key is missing.");
        if (cert.NotBefore > DateTime.Now) errors.Add("Certificate is not yet valid.");
        if (cert.NotAfter <= DateTime.Now) errors.Add("Certificate has expired.");
        if (!string.IsNullOrWhiteSpace(binding.HostName) && !CertificateService.CoversHost(cert, binding.HostName))
            errors.Add($"Certificate SAN/CN does not cover host '{binding.HostName}'.");

        if (errors.Count > 0)
        {
            MessageBox.Show(this, string.Join("\n", errors), "Validation blocked", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        var shared = IisService.GetBindingsSharingEndpoint(_bindingRows, binding);
        var endpoint = $"{(IisService.IsWildcardAddress(binding.IpAddress) ? "all IP addresses" : binding.IpAddress)}:{binding.Port}";
        var sharedWarning = "";
        if (shared.Count > 0)
        {
            var list = string.Join("\n", shared.Select(b =>
                $"  - {b.SiteName}{(string.IsNullOrWhiteSpace(b.HostName) ? " (no host name)" : $" ({b.HostName})")}"));
            sharedWarning =
                "WARNING: this binding has no SNI, so the certificate becomes the default for every\n" +
                $"hostname on {endpoint}. These other bindings share that certificate:\n" + list + "\n\n";
        }

        var preview = _easyMode
            ? $"Put this certificate on '{binding.SiteName}' ({binding.DisplayHost})?\n\n" +
              $"Certificate: {cert.Subject}\nGood until: {cert.NotAfter:yyyy-MM-dd}\n\n" +
              sharedWarning +
              "MICRO saves a safety backup copy first so you can undo this anytime."
            : $"Website: {binding.SiteName}\nBinding: {binding.BindingInformation}\n" +
              $"SSL mode: {binding.SslMode}\nSSL flags (full integer): {binding.SslFlags}\n\n" +
              $"New certificate: {cert.Subject}\nThumbprint: {cert.Thumbprint}\nExpires: {cert.NotAfter:yyyy-MM-dd}\n\n" +
              sharedWarning +
              "The existing SSL flags, IP, port, hostname, and SNI mode will be preserved.\n" +
              "A backup will be created automatically before applying. Continue?";

        if (!Confirm("Review SSL assignment", preview))
            return;

        await RunGuardedWriteAsync(
            $"Assigning {selected.Thumbprint} to {binding.SiteName}…",
            () =>
            {
                var backup = _iis.AssignCertificate(binding, selected.Thumbprint, selected.StoreName, _backup);
                return new WriteReport(
                    true,
                    "",
                    $"Assigned {selected.Thumbprint} to {binding.SiteName} ({binding.BindingInformation}).",
                    backup.RecordName);
            },
            "",
            "Assignment failed",
            "Assignment complete",
            [
                "To undo this change, use Backups & Restore.",
                "The certificate clients receive was probed on the live binding."
            ],
            async () =>
            {
                var probe = await _tlsProbe.ProbeAsync(binding);
                if (!probe.Succeeded)
                    return [$"Live TLS probe failed: {probe.Error}"];

                return
                [
                    $"Live TLS: {probe.Status} ({probe.TlsVersion}); served {probe.ServedDisplay}; host name {probe.HostNameMatch}."
                ];
            },
            journal: new JournalRequest("Certificate assignment", $"{binding.SiteName} ({binding.BindingInformation})"));
    }

    private async void ConvertSelectedSslMode()
    {
        if (!CanChangeBinding()) return;
        if (SelectedBinding() is not { } binding)
        {
            Notify("Select an HTTPS binding first.", "Nothing selected");
            return;
        }

        var isSni = (binding.SslFlags & 1) != 0;
        var isCcs = (binding.SslFlags & 2) != 0;

        string choiceText;
        int targetFlags;
        if (isCcs)
        {
            targetFlags = 1;
            choiceText = $"Convert {binding.SiteName} ({binding.BindingInformation}) from CCS to standard SNI (SslFlags = 1)?\n\nAfter converting, assign a LocalMachine certificate to this binding.";
        }
        else if (!isSni)
        {
            if (string.IsNullOrWhiteSpace(binding.HostName))
            {
                Refuse("This binding has no host name, so SNI or CCS cannot be enabled on it.", "Host name required");
                return;
            }
            targetFlags = binding.SslFlags | 1;
            choiceText = $"Enable SNI (SslFlags {binding.SslFlags} -> {targetFlags}) on {binding.SiteName} ({binding.BindingInformation})?";
        }
        else
        {
            targetFlags = binding.SslFlags | 3;
            choiceText = $"Switch {binding.SiteName} ({binding.BindingInformation}) from SNI to CCS + SNI (SslFlags {binding.SslFlags} -> {targetFlags})?\n\nEnsure CCS is enabled and the store holds {CcsService.CcsFileNameForHost(binding.HostName)}.";
        }

        if (!Confirm("Convert SSL mode", choiceText)) return;

        await RunGuardedWriteAsync(
            $"Updating SSL mode on {binding.SiteName}…",
            () =>
            {
                var bkp = _iis.ConvertBindingSslMode(binding, targetFlags, _backup);
                return new WriteReport(true, "", $"Updated SSL flags on {binding.SiteName} {binding.BindingInformation} to {targetFlags}.", bkp.RecordName);
            },
            "SSL mode was not changed:",
            "SSL mode conversion failed",
            "SSL mode updated",
            ["Backups & Rollback recorded the previous flags and certificate."],
            journal: new JournalRequest("SSL mode change", $"{binding.SiteName} ({binding.BindingInformation})"));
    }

    /// <summary>
    /// Adds one HTTP or HTTPS binding to a chosen website. The dialog checks the input first; the
    /// service takes the backup, writes the binding, reads IIS back, and writes the journal.
    /// </summary>
    private void AddBinding() => AddBinding(null, null);

    private async void AddBinding(string? preselectedSite, string? preselectedHost)
    {
        if (!CanChangeBinding()) return;

        IReadOnlyList<string> siteNames;
        try
        {
            siteNames = await Task.Run(() => _iis.GetSiteNames());
        }
        catch (Exception ex)
        {
            if (!IsDisposed) Refuse($"The IIS websites could not be read: {ex.Message}", "Add binding");
            return;
        }
        if (IsDisposed) return;

        if (siteNames.Count == 0)
        {
            Notify("IIS has no website yet. Create a website in IIS Manager first.", "Add binding");
            return;
        }

        using var dialog = new AddBindingDialog(
            siteNames,
            string.IsNullOrWhiteSpace(preselectedSite) ? SelectedBinding()?.SiteName ?? "" : preselectedSite,
            preselectedHost ?? "");
        if (dialog.ShowDialog(this) != DialogResult.OK || dialog.Preview is not { } preview)
            return;

        await RunGuardedWriteAsync(
            $"Adding IIS binding {preview.BindingInformation}…",
            () =>
            {
                var result = _siteBindings.Create(preview, _backup);
                return new WriteReport(result.Ok, result.Error, result.Detail, result.Backup?.RecordName);
            },
            "",
            "Add binding failed",
            "Binding added",
            [
                "The change journal records the new binding.",
                dialog.LaunchCertificateWizard
                    ? "Opening the 3-step Certificate Wizard next so you can attach a certificate."
                    : "An HTTPS binding has no certificate until you assign one."
            ]);

        if (IsDisposed) return;

        if (dialog.ApplyHttpsRedirectAndHsts)
        {
            var physicalPath = _coverageRows
                .FirstOrDefault(r => string.Equals(r.SiteName, preview.SiteName, StringComparison.OrdinalIgnoreCase) && !string.IsNullOrWhiteSpace(r.PhysicalPath))
                ?.PhysicalPath ?? "";

            if (physicalPath.Length > 0)
            {
                var policySvc = new HttpsPolicyService();
                var opts = new HttpsPolicyOptions(AddHsts: true, AddRedirect: true);
                var policyPreview = policySvc.Inspect(preview.SiteName, physicalPath, opts);
                if (policyPreview.Ok)
                {
                    var applied = policySvc.Apply(policyPreview, opts, _settings.BackupFolder);
                    ChangeJournalService.Record("web.config HTTPS redirect + HSTS", preview.SiteName,
                        applied.Ok ? applied.Detail : applied.Error,
                        applied.Ok ? "Applied during Add Binding." : "Not applied.", applied.Ok);
                }
            }
        }

        if ((dialog.LaunchCertificateWizard || dialog.LaunchAcmeWizard) && preview.Protocol.Equals("https", StringComparison.OrdinalIgnoreCase))
        {
            var added = _bindingRows.FirstOrDefault(b =>
                string.Equals(b.SiteName, preview.SiteName, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(b.BindingInformation, preview.BindingInformation, StringComparison.OrdinalIgnoreCase));
            if (added is not null)
            {
                if (dialog.LaunchAcmeWizard)
                    OpenAcmeDialog(added);
                else
                    OpenEasyCertificateWizard(added);
            }
        }
    }

    /// <summary>
    /// Removes the selected binding after a confirmation. The service backs up the configuration,
    /// removes only that binding, reads IIS back, and writes the journal.
    /// </summary>
    private async void RemoveSelectedBinding()
    {
        if (!CanChangeBinding()) return;

        if (SelectedBinding() is not { } binding)
        {
            Notify("Select a binding row first.", "Remove binding");
            return;
        }

        var preview = _siteBindings.InspectRemove(binding.SiteName, binding.Protocol, binding.BindingInformation);
        if (!preview.Ok)
        {
            Refuse(preview.Error, "Remove binding");
            return;
        }

        if (!Confirm(
                "Remove IIS binding",
                $"Remove {binding.Protocol.ToUpperInvariant()} binding {binding.BindingInformation} from '{binding.SiteName}'?\n\n{preview.Summary}"))
            return;

        await RunGuardedWriteAsync(
            $"Removing IIS binding {binding.BindingInformation}…",
            () =>
            {
                var result = _siteBindings.Remove(preview, _backup);
                return new WriteReport(result.Ok, result.Error, result.Detail, result.Backup?.RecordName);
            },
            "",
            "Remove binding failed",
            "Binding removed",
            [
                "The change journal records the removed binding.",
                "A copy of applicationHost.config is in the backup folder."
            ]);
    }

    private async void RestartSelectedSite()
    {
        if (!CanChangeBinding()) return;
        if (SelectedBinding() is not { } binding)
        {
            Notify("Select an HTTPS binding first.", "Nothing selected");
            return;
        }

        if (!Confirm("Restart IIS site", $"Restart IIS website '{binding.SiteName}' and recycle its application pool(s) to flush cached TLS certificates?"))
            return;

        _status.Text = $"Restarting '{binding.SiteName}'…";
        try
        {
            var msg = await Task.Run(() => _iis.RestartSite(binding.SiteId, binding.SiteName));
            if (IsDisposed) return;
            Notify(msg, "Site restarted");
            RunVerifyTls([binding]);
        }
        catch (Exception ex)
        {
            if (IsDisposed) return;
            MessageBox.Show(this, ex.Message, "Site restart failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private async Task MoveSelectedWebsiteContentAsync()
    {
        if (!CanChangeBinding()) return;
        if (SelectedBinding() is not { } binding)
        {
            Notify("Select an HTTPS binding for the website first.", "Nothing selected");
            return;
        }

        using var folderDialog = new FolderBrowserDialog
        {
            Description = "Choose an empty destination folder on a drive with enough free space. The existing website folders will be kept unless you choose to remove them after migration.",
            ShowNewFolderButton = true,
            SelectedPath = Path.GetPathRoot(Environment.SystemDirectory) ?? Environment.SystemDirectory
        };
        if (folderDialog.ShowDialog(this) != DialogResult.OK) return;

        IisSiteMigrationPlan plan;
        try
        {
            plan = _siteMigration.Prepare(binding.SiteId, binding.SiteName, folderDialog.SelectedPath);
        }
        catch (Exception ex)
        {
            Refuse(ex.Message, "Website migration could not be prepared");
            return;
        }

        if (string.Equals(
                Path.GetPathRoot(plan.SourceRoot),
                Path.GetPathRoot(plan.DestinationRoot),
                StringComparison.OrdinalIgnoreCase) &&
            !Confirm(
                "Destination is on the same volume",
                "The selected folder is on the same volume as the website root, so this migration will not free space on the source drive. Continue anyway?"))
        {
            return;
        }

        var mappings = string.Join(
            Environment.NewLine,
            plan.Entries.Select(entry =>
                $"{entry.ApplicationPath} / {entry.VirtualDirectoryPath}{Environment.NewLine}  {entry.SourcePath}{Environment.NewLine}  -> {entry.DestinationPath}"));
        var preview =
            $"Website: {plan.SiteName} (#{plan.SiteId}){Environment.NewLine}" +
            $"Destination root: {plan.DestinationRoot}{Environment.NewLine}{Environment.NewLine}" +
            "All IIS applications and virtual directories will be copied, including NTFS permissions. " +
            "The live site stays online for the initial copy, then is stopped while the final sync and IIS path switch run. " +
            "The original folders are kept until the migration succeeds; you will be asked separately before any removal. " +
            "IIS application-pool access is not reconfigured; for a network share, ensure the app-pool identity has both share and NTFS access." +
            $"{Environment.NewLine}{Environment.NewLine}{mappings}{Environment.NewLine}{Environment.NewLine}Continue?";
        if (!Confirm("Move website content", preview)) return;

        _siteMigrationBusy = true;
        UpdateActionButtons();
        _status.Text = $"Copying website '{plan.SiteName}'…";
        try
        {
            var result = await Task.Run(() => _siteMigration.Migrate(plan));
            if (IsDisposed) return;

            var cleanupPrompt =
                $"The IIS path switch succeeded and the website is {(result.SiteWasRunning ? "running" : "still stopped, as it was before migration")} at:{Environment.NewLine}" +
                $"{plan.DestinationRoot}{Environment.NewLine}{Environment.NewLine}" +
                "First validate the website and its writable folders at the new location. Only choose Yes when you are ready to permanently delete the old content; this cannot be undone. The default is to keep it:" +
                $"{Environment.NewLine}{string.Join(Environment.NewLine, SiteMigrationPathPlanner.GetOutermostSourcePaths(plan.Entries))}";
            if (MessageBox.Show(
                    this,
                    cleanupPrompt,
                    "Remove original website folders?",
                    MessageBoxButtons.YesNo,
                    MessageBoxIcon.Warning,
                    MessageBoxDefaultButton.Button2) == DialogResult.Yes)
            {
                _status.Text = $"Removing original folders for '{plan.SiteName}'…";
                var cleanup = await Task.Run(() => _siteMigration.RemoveOriginalContent(plan));
                if (IsDisposed) return;
                if (cleanup.Succeeded)
                    Notify(cleanup.Detail, "Original folders removed");
                else
                    Refuse(cleanup.Detail, "Original-folder cleanup incomplete");
            }
            else
            {
                Notify(
                    $"Website '{plan.SiteName}' now uses:{Environment.NewLine}{plan.DestinationRoot}{Environment.NewLine}{Environment.NewLine}" +
                    "The original content was kept for rollback. Remove it manually only after validating the site.",
                    "Website migration complete");
            }

            _status.Text = $"Website '{plan.SiteName}' migrated to {plan.DestinationRoot}.";
            RefreshData();
        }
        catch (Exception ex)
        {
            if (IsDisposed) return;
            MessageBox.Show(this, ex.Message, "Website migration failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
            _status.Text = "Website migration failed.";
        }
        finally
        {
            _siteMigrationBusy = false;
            if (!IsDisposed)
                UpdateActionButtons();
        }
    }

    private async void AuditSelectedBindingTls()
    {
        if (SelectedBinding() is not { } binding)
        {
            Notify("Select an HTTPS binding in the HTTPS Bindings tab first.", "Nothing selected");
            return;
        }

        _probing = true;
        UpdateActionButtons();
        _status.Text = $"Auditing TLS 1.0–1.3 and cipher suites for {binding.DisplayHost}:{binding.Port}…";
        try
        {
            var audit = await _tlsProbe.AuditProtocolsAndCiphersAsync(binding);
            if (IsDisposed) return;

            var key = BindingIdentity(binding);
            if (audit.HasDeprecatedProtocols || audit.HasWeakCiphers)
            {
                _protocolFindings[key] = new HealthFinding
                {
                    Severity = "Critical",
                    Category = "Weak TLS protocol/cipher",
                    Target = audit.Target,
                    Message = $"Weak TLS protocols/ciphers accepted on '{binding.SiteName}' ({binding.BindingInformation}): {audit.Summary}",
                    ActionLabel = "Audit TLS / Ciphers…",
                    ActionKind = FindingActionKind.AuditTlsProtocols,
                    SiteName = binding.SiteName,
                    BindingInformation = binding.BindingInformation,
                    HostName = binding.HostName
                };
            }
            else
            {
                _protocolFindings.Remove(key);
            }
            RefreshHealthFindings();

            var lines = new List<string>
            {
                $"Target:  {audit.Target} (Site: {binding.SiteName})",
                $"Result:  {audit.Summary}",
                "",
                "Protocol matrix:"
            };
            foreach (var c in audit.Checks)
            {
                var statusText = c.Accepted ? $"ACCEPTED — Cipher: {c.CipherAlgorithm}" : "Rejected / Disabled";
                lines.Add($"  {c.ProtocolName,-8} | {statusText} | {c.Note}");
            }

            using var dlg = new TextReportDialog(
                $"TLS Protocol & Cipher Audit — {audit.Target}",
                audit.Summary,
                string.Join(Environment.NewLine, lines));
            dlg.ShowDialog(this);
        }
        catch (Exception ex)
        {
            if (!IsDisposed)
                MessageBox.Show(this, ex.Message, "TLS audit failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
        finally
        {
            _probing = false;
            if (!IsDisposed) UpdateActionButtons();
        }
    }

    private void InspectSelectedBindingCert()
    {
        if (SelectedBinding() is not { } binding)
        {
            Notify("Select an HTTPS binding first.", "Nothing selected");
            return;
        }

        if ((binding.SslFlags & 2) != 0)
        {
            var res = _ccsRows.FirstOrDefault(r => string.Equals(r.BindingInformation, binding.BindingInformation, StringComparison.OrdinalIgnoreCase));
            if (res is { ResolvedFile.Length: > 0 } && _ccsLatest.StorePath.Length > 0)
            {
                InspectPfx(Path.Combine(_ccsLatest.StorePath, res.ResolvedFile), $"CCS Store File: {res.ResolvedFile}");
                return;
            }
            Refuse("This CCS binding does not currently resolve to a readable store file.", "No resolved file");
            return;
        }

        if (string.IsNullOrWhiteSpace(binding.CertificateThumbprint))
        {
            Refuse("This binding records no certificate thumbprint in IIS.", "No certificate");
            return;
        }

        var details = CertificateDetailService.FromMachineStore(binding.CertificateThumbprint, binding.CertificateStore);
        if (details is null)
        {
            Refuse($"Certificate {binding.CertificateThumbprint} was not found in LocalMachine\\{binding.CertificateStore}.", "Missing from store");
            return;
        }

        using var dlg = new CertificateDetailsDialog(details);
        dlg.ShowDialog(this);
    }

    private void InspectSelectedMachineCert()
    {
        if (_certificates.CurrentRow?.DataBoundItem is not CertificateHygieneRow row)
        {
            Notify("Select a certificate in LocalMachine Certificates first.", "Nothing selected");
            return;
        }

        var details = CertificateDetailService.FromMachineStore(row.Thumbprint, row.StoreName);
        if (details is null)
        {
            Refuse("Certificate is no longer present in LocalMachine store.", "Not found");
            return;
        }

        using var dlg = new CertificateDetailsDialog(details);
        dlg.ShowDialog(this);
    }

    private void InspectSelectedCcsFile()
    {
        if (SelectedStoreFile() is not { } file) return;
        if (_ccsLatest.StorePath.Length == 0) return;
        InspectPfx(Path.Combine(_ccsLatest.StorePath, file.FileName), $"CCS Store File: {file.FileName}");
    }

    private void InspectPfx(string path, string sourceLabel)
    {
        var (details, error) = CertificateDetailService.FromPfxFile(path, sourceLabel);
        if (details is null)
        {
            using var pwdDlg = new SecurePasswordDialog("PFX password to inspect", $"Enter PFX password for {Path.GetFileName(path)}:");
            if (pwdDlg.ShowDialog(this) != DialogResult.OK) return;
            using var pwd = pwdDlg.Password;
            (details, error) = CertificateDetailService.FromPfxFile(path, sourceLabel, pwd);
        }

        if (details is null)
        {
            Refuse(error, "Cannot inspect PFX");
            return;
        }

        using var dlg = new CertificateDetailsDialog(details);
        dlg.ShowDialog(this);
    }

    private async void RemoveSelectedUnusedCert()
    {
        if (!CanChangeBinding()) return;
        if (_certificates.CurrentRow?.DataBoundItem is not CertificateHygieneRow row)
        {
            Notify("Select a certificate in LocalMachine Certificates first.", "Nothing selected");
            return;
        }

        if (!row.CanRemove)
        {
            Refuse($"Cannot remove this certificate: {row.Usage} ({row.UsedBy}).", "Certificate in use");
            return;
        }

        var prompt =
            $"Remove unused certificate from LocalMachine\\{row.StoreName}?\n\n" +
            $"Subject: {row.Subject}\nThumbprint: {row.Thumbprint}\nExpires: {row.NotAfter}\nStatus: {row.Usage}\n\n" +
            "A public certificate reference (.cer + metadata, never the private key) will be saved to the backup folder first.";

        if (!Confirm("Remove unused certificate", prompt)) return;

        await RunGuardedWriteAsync(
            $"Removing unused certificate {row.Thumbprint}…",
            () =>
            {
                var (ok, msg) = CertificateHygieneService.RemoveUnusedMachineCertificate(row.Thumbprint, row.StoreName, _backup.BackupFolder);
                return new WriteReport(ok, ok ? "" : msg, msg, null);
            },
            "",
            "Certificate removal failed",
            "Unused certificate removed",
            Array.Empty<string>(),
            journal: new JournalRequest("Certificate removal", row.Thumbprint));
    }

    private async void CleanAllExpiredUnusedCerts()
    {
        if (!IsAdministrator())
        {
            if (!RequireAdmin()) return;
        }

        var targets = _certRows.Where(r => r.CanRemove && r.IsExpired).ToList();
        if (targets.Count == 0)
        {
            Notify("There are no expired unused certificates to remove.", "Certificate store clean");
            return;
        }

        var preview = string.Join("\n", targets.Take(8).Select(t => $"• {t.Subject} (expired {t.NotAfter}, {t.Thumbprint[..Math.Min(10, t.Thumbprint.Length)]}…)"));
        if (targets.Count > 8)
            preview += $"\n… and {targets.Count - 8} more.";

        if (!Confirm("Remove ALL expired unused certificates",
                $"Found {targets.Count} expired certificate(s) not used by any IIS binding or HTTP.sys mapping:\n\n{preview}\n\n" +
                $"Public .cer reference backups will be saved to {_backup.BackupFolder} first.\n\nContinue?"))
            return;

        await RunGuardedWriteAsync(
            $"Cleaning up {targets.Count} expired unused certificate(s)…",
            () =>
            {
                var (removed, failed, details) = CertificateHygieneService.RemoveAllExpiredUnusedCertificates(_certRows, _backup.BackupFolder);
                var ok = removed > 0 && failed == 0;
                var msg = $"Removed {removed} expired certificate(s), {failed} failed.\n\n{string.Join("\n", details.Take(12))}";
                return new WriteReport(ok || removed > 0, failed > 0 && removed == 0 ? msg : "", msg, null);
            },
            "",
            "Bulk cleanup failed",
            "Expired unused certificates removed",
            Array.Empty<string>(),
            journal: new JournalRequest("Bulk certificate cleanup", $"{targets.Count} expired unused cert(s)"));
    }

    private async void CheckAllRevocationOnline()
    {
        if (_probing) return;
        if (_bindingRows.All(b => (b.SslFlags & 2) != 0 || string.IsNullOrWhiteSpace(b.CertificateThumbprint)))
        {
            Notify("No non-CCS HTTPS bindings with LocalMachine certificates were found to check.", "Nothing to check");
            return;
        }

        _probing = true;
        UpdateActionButtons();
        _status.Text = "Checking online revocation (CRL / OCSP) across binding certificates…";
        try
        {
            var results = await CertificateDetailService.CheckOnlineRevocationBatchAsync(_bindingRows);
            if (IsDisposed) return;

            var revokedCount = results.Count(r => r.HasRevoked);
            var issueCount = results.Count(r => r.HasFailure);
            var reportLines = results.Select(r =>
                $"[{(r.HasRevoked ? "REVOKED" : r.HasFailure ? "WARNING" : "OK")}] {r.Subject} ({r.Thumbprint[..Math.Min(10, r.Thumbprint.Length)]}…) — {r.Summary}\r\n    Sites: {r.Sites}");

            var headerText = $"Checked {results.Count} unique certificate(s) online via CRL/OCSP: {revokedCount} REVOKED, {issueCount} warning/inconclusive.";
            using var reportDlg = new TextReportDialog("Bulk Online Revocation Check (CRL / OCSP)", headerText, string.Join("\r\n\r\n", reportLines));
            reportDlg.ShowDialog(this);
        _status.Text = headerText;
        }
        finally
        {
            _probing = false;
            if (!IsDisposed) UpdateActionButtons();
        }
    }

    private async void AssignSelectedCertToMatchingSites()
    {
        if (!CanChangeBinding()) return;
        if (_certificates.CurrentRow?.DataBoundItem is not CertificateHygieneRow row)
        {
            Notify("Pick a certificate in the list first.", "Nothing selected");
            return;
        }

        if (!row.HasPrivateKey.StartsWith("Yes", StringComparison.OrdinalIgnoreCase))
        {
            Refuse("This certificate does not have a private key and cannot be bound to IIS websites.", "No private key");
            return;
        }

        if (row.IsExpired)
        {
            Refuse($"This certificate expired on {row.NotAfter}. Pick a valid certificate.", "Certificate expired");
            return;
        }

        using var cert = IisService.FindCertificate(row.Thumbprint, row.StoreName);
        if (cert is null)
        {
            Refuse("Could not load the certificate from LocalMachine store.", "Certificate not found");
            return;
        }

        var normalizedTarget = IisService.Normalize(row.Thumbprint);
        var matching = _bindingRows
            .Where(b => (b.SslFlags & 2) == 0 &&
                        !string.IsNullOrWhiteSpace(b.HostName) &&
                        CertificateService.CoversHost(cert, b.HostName) &&
                        !string.Equals(IisService.Normalize(b.CertificateThumbprint), normalizedTarget, StringComparison.OrdinalIgnoreCase))
            .ToList();

        if (matching.Count == 0)
        {
            Notify("No additional non-CCS IIS websites with matching hostnames need this certificate.", "No matching sites");
            return;
        }

        var siteList = string.Join("\n", matching.Take(10).Select(b => $"• {b.SiteName} ({b.BindingInformation})"));
        if (matching.Count > 10)
            siteList += $"\n… and {matching.Count - 10} more.";

        if (!Confirm(
                "Assign certificate to all matching websites",
                $"Apply certificate {row.Thumbprint[..Math.Min(10, row.Thumbprint.Length)]}… ({row.Subject}) to {matching.Count} matching website(s)?\n\n{siteList}\n\nMICRO saves a backup before each binding update and tests TLS afterward."))
        {
            return;
        }

        _rollingBack = true;
        UpdateActionButtons();
        _status.Text = $"Assigning certificate to {matching.Count} matching website(s)…";
        try
        {
            var results = await Task.Run(async () =>
            {
                var lines = new List<string>();
                foreach (var b in matching)
                {
                    var backup = _iis.AssignCertificate(b, row.Thumbprint, row.StoreName, _backup);
                    var probe = await _tlsProbe.ProbeAsync(b);
                    var probeMsg = probe.Succeeded ? $"TLS OK ({probe.TlsVersion})" : probe.Error;
                    lines.Add($"\u2713 {b.SiteName} ({b.DisplayHost}) — {probeMsg}");
                    ChangeJournalService.Record("Bulk certificate assignment", $"{b.SiteName} ({b.BindingInformation})",
                        $"Bound {row.Thumbprint} (backup {backup.RecordName})", probeMsg, true);
                }
                return lines;
            });

            if (IsDisposed) return;
            Notify($"Updated {results.Count} website(s):\n\n{string.Join("\n", results.Take(12))}", "Matching websites updated");
            RefreshData();
        }
        catch (Exception ex)
        {
            if (!IsDisposed) Refuse(ex.Message, "Bulk assignment failed");
        }
        finally
        {
            _rollingBack = false;
            if (!IsDisposed) UpdateActionButtons();
        }
    }

    private void OpenCsrDialog(string initialHost = "")
    {
        if (!IsAdministrator())
        {
            if (!RequireAdmin()) return;
        }
        using var dlg = new CsrDialog(initialHost);
        dlg.ShowDialog(this);
        if (dlg.AnyCertificateInstalled)
            RefreshData();
    }

    private void OpenCreateSelfSignedDialog(string? suggestedHost = null)
    {
        suggestedHost ??= SelectedBinding()?.HostName;
        using var dlg = new SelfSignedCertDialog(suggestedHost);
        if (dlg.ShowDialog(this) != DialogResult.OK)
            return;

        var options = dlg.BuildOptions();
        try
        {
            if (options.InstallToLocalMachine && !IsAdministrator())
            {
                if (!RequireAdmin()) return;
            }

            var service = new SelfSignedCertService();
            var result = service.Create(options);
            if (!result.Ok)
            {
                Refuse(result.Error, "Certificate creation failed");
                ChangeJournalService.Record("Create self-signed cert", options.CommonName, result.Error, "Not applied.", false);
                return;
            }

            var destinationSummary = (options.InstallToLocalMachine, string.IsNullOrEmpty(result.OutputPath)) switch
            {
                (true, false) => $"Installed into LocalMachine\\My and exported to {result.OutputPath}",
                (true, true) => "Installed into LocalMachine\\My",
                _ => $"Exported to {result.OutputPath}"
            };

            ChangeJournalService.Record(
                "Create self-signed cert",
                result.Thumbprint,
                $"{result.Subject} ({options.KeyAlgorithm}, valid until {result.NotAfter:yyyy-MM-dd})",
                destinationSummary,
                true);

            if (options.InstallToLocalMachine)
                RefreshData();

            Notify(
                $"Self-signed certificate created (pure C#).\n\n" +
                $"Subject: {result.Subject}\n" +
                $"Thumbprint: {result.Thumbprint}\n" +
                $"Valid until: {result.NotAfter:yyyy-MM-dd}\n" +
                $"Destination: {destinationSummary}",
                "Self-signed certificate created");
        }
        finally
        {
            options.PfxPassword?.Dispose();
        }
    }

    private async Task ExportSelectedWebsiteSnapshotAsync()
    {
        var siteName = SelectedBinding()?.SiteName ?? (_bindingRows.Count > 0 ? _bindingRows[0].SiteName : null);
        if (string.IsNullOrWhiteSpace(siteName))
        {
            Notify("Pick a website row first to package its portable snapshot.", "No website selected");
            return;
        }

        var (ok, spec, err) = SiteSnapshotService.CaptureLiveSite(siteName);
        if (!ok || spec is null)
        {
            Refuse(err, "Website snapshot unavailable");
            return;
        }

        using var sfd = new SaveFileDialog
        {
            Title = $"Save portable snapshot (.zip) — {spec.SiteName}",
            Filter = "Portable Website Snapshot (*.zip)|*.zip",
            FileName = $"MicroIIS-Care-SiteSnapshot-{spec.SiteName}-{DateTime.Now:yyyyMMdd-HHmm}.zip"
        };
        if (sfd.ShowDialog(this) != DialogResult.OK)
            return;

        string? pfxPwd = null;
        if (IsAdministrator() && Confirm("Include encrypted certificate .pfx copy?",
                $"Also bundle exportable HTTPS certificate(s) for '{spec.SiteName}' protected by a password?\n\n" +
                "Choose No to export site files, web.config, bindings, and SHA-256 inventory without private keys."))
        {
            using var pwdDlg = new SecurePasswordDialog(
                "Protect Bundled PFX Certificates",
                "Enter a password used to encrypt any bundled .pfx files inside the snapshot:");
            if (pwdDlg.ShowDialog(this) != DialogResult.OK)
                return;

            pfxPwd = PfxFile.Reveal(pwdDlg.Password);
            if (string.IsNullOrEmpty(pfxPwd))
            {
                Notify("No password was entered, so certificate .pfx files will be excluded from this snapshot (only metadata, web.config, and site files will be packaged).", "PFX password blank");
                pfxPwd = null;
            }
        }

        _status.Text = $"Packaging portable snapshot for '{spec.SiteName}'…";
        var res = await Task.Run(() => SiteSnapshotService.ExportPackage(spec, sfd.FileName, includeSiteFiles: true, certificatePfxPassword: pfxPwd));
        if (IsDisposed) return;

        if (!res.Ok)
        {
            MessageBox.Show(this, res.Error, "Snapshot export failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
            _status.Text = "Website snapshot export failed.";
            return;
        }

        _status.Text = res.Summary;
        Notify(res.Summary, "Website snapshot saved");
    }

    private async void SyncSelectedHttpSysMapping()
    {
        if (!CanChangeBinding()) return;
        if (_mappings.CurrentRow?.DataBoundItem is not SslMappingRow mapRow)
        {
            Notify("Select an HTTP.sys mapping row first.", "Nothing selected");
            return;
        }

        var binding = _bindingRows.FirstOrDefault(b =>
            string.Equals(SslMappingReconciler.ExpectedKey(b), mapRow.Endpoint, StringComparison.OrdinalIgnoreCase) &&
            (b.SslFlags & 2) == 0);

        if (binding is null)
        {
            Refuse("Select a row associated with a non-CCS IIS binding that has a certificate thumbprint.", "Cannot sync mapping");
            return;
        }

        if (!Confirm("Sync HTTP.sys mapping to IIS",
                $"Write HTTP.sys mapping '{mapRow.Endpoint}' to serve IIS binding's certificate:\n\n" +
                $"Site: {binding.SiteName} ({binding.BindingInformation})\n" +
                $"Thumbprint: {binding.CertificateThumbprint}\nStore: {binding.CertificateStore}\n\n" +
                "A binding backup will be recorded first. Continue?"))
            return;

        await RunGuardedWriteAsync(
            $"Syncing HTTP.sys mapping {mapRow.Endpoint}…",
            () =>
            {
                var (ok, msg, bkp) = _iis.SyncHttpSysMapping(binding, _backup);
                return new WriteReport(ok, ok ? "" : msg, msg, bkp?.RecordName);
            },
            "HTTP.sys mapping was not updated:",
            "HTTP.sys sync failed",
            "HTTP.sys mapping synced",
            ["Run Verify TLS (SNI) to confirm what clients are served."],
            journal: new JournalRequest("HTTP.sys mapping sync", mapRow.Endpoint));
    }

    private async void DeleteSelectedOrphanMapping()
    {
        if (!CanChangeBinding()) return;
        if (_mappings.CurrentRow?.DataBoundItem is not SslMappingRow mapRow)
        {
            Notify("Select an orphan HTTP.sys mapping row first.", "Nothing selected");
            return;
        }

        if (!mapRow.Status.StartsWith("Orphan mapping", StringComparison.OrdinalIgnoreCase))
        {
            Refuse("Only orphan HTTP.sys mappings (with no matching IIS binding) can be removed here.", "Not an orphan mapping");
            return;
        }

        if (!Confirm("Remove orphan HTTP.sys mapping",
                $"Delete HTTP.sys SSL mapping '{mapRow.Endpoint}' ({mapRow.ServedCertificate})?\n\nNo IIS binding matched this mapping."))
            return;

        await RunGuardedWriteAsync(
            $"Removing HTTP.sys mapping {mapRow.Endpoint}…",
            () =>
            {
                var res = _httpSys.DeleteMapping(mapRow.Endpoint);
                return new WriteReport(res.Succeeded, res.Succeeded ? "" : res.Message, res.Message, null);
            },
            "HTTP.sys mapping was not removed:",
            "Removal failed",
            "Orphan mapping removed",
            Array.Empty<string>(),
            journal: new JournalRequest("HTTP.sys mapping removal", mapRow.Endpoint));
    }

}
