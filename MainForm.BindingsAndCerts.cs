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
    private readonly CheckBox _hideDevHttpSys = new() { Text = "Hide IIS Express / dev (44300–44399)", AutoSize = true };
    private readonly CheckBox _httpSysIssuesOnly = new() { Text = "Issues only", AutoSize = true };
    private readonly Label _mappingState = new();
    private readonly Button _certDetails = new();
    private readonly Button _removeUnusedCert = new();
    private readonly Button _openCsrCerts = new();
    private readonly Button _convertSslMode = new();
    private readonly Button _restartSite = new();
    private readonly Button _auditProtocols = new();
    private readonly Button _hardenTls = new();
    private readonly Button _syncHttpSys = new();
    private readonly Button _deleteOrphanMapping = new();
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
            Text = "What IIS reports from applicationHost.config. Right-click any row to inspect cert, verify TLS, convert mode, restart site, or jump across tabs."
        };
        var bindBanner = GridHelper.CreateBanner(bindState);
        var bindFilterBar = GridHelper.CreateFilterBar("Filter bindings by site, host, IP, thumbprint, or TLS status…", out _bindFilter);
        _bindFilter.TextChanged += (_, _) => ApplyBindingsFilter();
        GridHelper.Configure(_bindings);
        GridHelper.AttachRowTone<BindingRecord>(_bindings, b =>
            b.CertificateStatus.Contains("Expired", StringComparison.OrdinalIgnoreCase) ||
            b.CertificateStatus.Contains("Missing", StringComparison.OrdinalIgnoreCase) ||
            b.CertificateStatus.Contains("Host mismatch", StringComparison.OrdinalIgnoreCase) ||
            b.CertificateStatus.Contains("No private key", StringComparison.OrdinalIgnoreCase) ||
            b.LiveTls.StartsWith("Failed", StringComparison.Ordinal) ||
            b.LiveTls.StartsWith("Expired", StringComparison.Ordinal) ||
            b.LiveTls.StartsWith("Host name mismatch", StringComparison.Ordinal)
                ? RowTone.Bad
                : b.CertificateStatus.Contains("Expires within", StringComparison.OrdinalIgnoreCase) ||
                  b.LiveTls.StartsWith("Chain problem", StringComparison.Ordinal)
                    ? RowTone.Warn
                    : b.LiveTls.StartsWith("Verified", StringComparison.Ordinal)
                        ? RowTone.Good
                        : RowTone.Normal);
        _convertSslMode.Text = "Convert SSL mode…"; _convertSslMode.Click += (_, _) => ConvertSelectedSslMode();
        _restartSite.Text = "Restart IIS site…"; _restartSite.Click += (_, _) => RestartSelectedSite();
        _auditProtocols.Text = "Audit TLS / Ciphers…"; _auditProtocols.Click += (_, _) => AuditSelectedBindingTls();
        _hardenTls.Text = "Harden TLS…"; _hardenTls.Click += (_, _) => OpenTlsHardening();
        var bindDetailsBtn = new Button { Text = "Certificate details…" }; bindDetailsBtn.Click += (_, _) => InspectSelectedBindingCert();
        var bindBar = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, _convertSslMode, _restartSite, _auditProtocols, bindDetailsBtn, _hardenTls);
        _bindTab.Controls.Add(_bindings);
        _bindTab.Controls.Add(bindFilterBar);
        _bindTab.Controls.Add(bindBanner);
        _bindTab.Controls.Add(bindBar);
    }

    private void BuildCertificatesTab()
    {
        _certTab.Padding = new Padding(4);
        _certUnusedOnly.Checked = _settings.UnusedExpiredCertsOnly;
        var certFilterBar = GridHelper.CreateFilterBar("Filter certificates by subject, DNS name, thumbprint, or usage…", out _certFilter, _certUnusedOnly);
        _certFilter.TextChanged += (_, _) => ApplyCertificatesFilter();
        _certUnusedOnly.CheckedChanged += (_, _) => { SaveFilterPreferences(); ApplyCertificatesFilter(); };
        GridHelper.Configure(_certificates);
        GridHelper.AttachRowTone<CertificateHygieneRow>(_certificates, c =>
            c.Usage.Contains("EXPIRED", StringComparison.OrdinalIgnoreCase) ? RowTone.Bad
            : c.IsExpired || c.Usage.StartsWith("Superseded", StringComparison.Ordinal) || c.Usage == "Unused" ? RowTone.Warn
            : RowTone.Good);
        _removeUnusedCert.Text = "Remove unused cert…"; _removeUnusedCert.Click += (_, _) => RemoveSelectedUnusedCert();
        _certDetails.Text = "Certificate details…"; _certDetails.Click += (_, _) => InspectSelectedMachineCert();
        _openCsrCerts.Text = "Generate CSR / Complete…"; _openCsrCerts.Click += (_, _) => OpenCsrDialog();
        var certBar = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, _removeUnusedCert, _certDetails, _openCsrCerts);
        _certTab.Controls.Add(_certificates);
        _certTab.Controls.Add(certFilterBar);
        _certTab.Controls.Add(certBar);
    }

    private void BuildCoverageTab()
    {
        _coverageTab.Padding = new Padding(4);
        _coverageState.Text = "Plain HTTP endpoints have not been read yet.";
        _coverageState.Cursor = Cursors.Hand;
        _coverageState.Click += (_, _) => ShowFullText("HTTP Coverage", _coverageState.Text);
        var coverageBanner = GridHelper.CreateBanner(_coverageState);
        var coverageFilterBar = GridHelper.CreateFilterBar(
            "Filter endpoints by site, host, port, HTTPS binding, or assessment…", out _coverageFilter);
        _coverageFilter.TextChanged += (_, _) => ApplyCoverageFilter();
        GridHelper.Configure(_plainHttpGrid);
        GridHelper.AttachRowTone<PlainHttpEndpointRow>(_plainHttpGrid, r =>
            r.Assessment == "No HTTPS" ? RowTone.Bad
            : r.Assessment == "Plain HTTP alongside HTTPS" ? RowTone.Warn
            : RowTone.Normal);
        var openIis = new Button { Text = "Open IIS Manager…" };
        openIis.Click += (_, _) => OpenIisManager();
        var applyPolicy = new Button { Text = "Apply HSTS / HTTPS redirect…" };
        applyPolicy.Click += (_, _) => ApplyHttpsPolicyToSelectedSite();
        var restorePolicy = new Button { Text = "Restore web.config…" };
        restorePolicy.Click += (_, _) => RestoreHttpsPolicy();
        _checkEndpoints.Click += (_, _) => CheckCoverageEndpoints();
        var coverageBar = GridHelper.CreateActionFlowBar(
            DockStyle.Bottom, FlowDirection.RightToLeft, openIis, _checkEndpoints, applyPolicy, restorePolicy);
        _coverageTab.Controls.Add(_plainHttpGrid);
        _coverageTab.Controls.Add(coverageFilterBar);
        _coverageTab.Controls.Add(coverageBanner);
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
        _checkEndpoints.Text = "Checking endpoints…";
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
            _checkEndpoints.Text = "Check endpoints";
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
            Notify("The IIS site root folder is unknown, so its web.config cannot be found. Refresh IIS first.",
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
        _mappingState.Text = "HTTP.sys mapping discovery has not run yet.";
        _mappingState.Cursor = Cursors.Hand;
        _mappingState.Click += (_, _) => ShowFullText("HTTP.sys Discovery Status", _mappingState.Text);
        var mapBanner = GridHelper.CreateBanner(_mappingState);
        _hideDevHttpSys.Checked = _settings.HideDevHttpSysPorts;
        _httpSysIssuesOnly.Checked = _settings.HttpSysIssuesOnly;
        var mapFilterBar = GridHelper.CreateFilterBar("Filter HTTP.sys mappings by endpoint, binding, certificate, or status…", out _mapFilter, _hideDevHttpSys, _httpSysIssuesOnly);
        _mapFilter.TextChanged += (_, _) => ApplyMappingsFilter();
        _hideDevHttpSys.CheckedChanged += (_, _) => { SaveFilterPreferences(); ApplyMappingsFilter(); };
        _httpSysIssuesOnly.CheckedChanged += (_, _) => { SaveFilterPreferences(); ApplyMappingsFilter(); };
        GridHelper.Configure(_mappings);
        GridHelper.AttachRowTone<SslMappingRow>(_mappings, m =>
            m.Status.StartsWith("MISMATCH", StringComparison.OrdinalIgnoreCase) || m.Status.StartsWith("No HTTP.sys", StringComparison.OrdinalIgnoreCase)
                ? RowTone.Bad
                : SslMappingReconciler.IsIssue(m) ? RowTone.Warn
                : RowTone.Good);
        _syncHttpSys.Text = "Sync HTTP.sys to IIS…"; _syncHttpSys.Click += (_, _) => SyncSelectedHttpSysMapping();
        _deleteOrphanMapping.Text = "Remove orphan mapping…"; _deleteOrphanMapping.Click += (_, _) => DeleteSelectedOrphanMapping();
        var mapBar = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, _deleteOrphanMapping, _syncHttpSys);
        _mapTab.Controls.Add(_mappings);
        _mapTab.Controls.Add(mapFilterBar);
        _mapTab.Controls.Add(mapBanner);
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
            _status.Text = "Importing PFX into LocalMachine\\My…";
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
                "This binding uses Central Certificate Store (CCS). Manage its store file in the Central Certificate Store or Renewal Posture tab, or convert its SSL mode first.",
                "CCS binding");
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

        var preview =
            $"Website: {binding.SiteName}\nBinding: {binding.BindingInformation}\n" +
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
