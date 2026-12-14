using System.Diagnostics;
using System.Security;
using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;
using MicronIISSSLManager.UI;

namespace MicronIISSSLManager;

public sealed partial class MainForm
{
    private readonly DataGridView _ccsBindings = new();
    private readonly DataGridView _ccsFiles = new();
    private readonly DataGridView _renewal = new();
    private readonly DataGridView _handoffGrid = new();
    private TextBox _ccsFileFilter = null!;
    private TextBox _renewalFilter = null!;
    private readonly Label _ccsStatus = new();
    private readonly Label _renewalState = new();
    private readonly Label _handoffCaption = new();
    private readonly Button _ccsConfigure = new();
    private readonly Button _ccsDisable = new();
    private readonly Button _ccsRefreshCcs = new();
    private readonly Button _ccsImportFile = new();
    private readonly Button _fixCcsFileName = new();
    private readonly Button _removeCcsFile = new();
    private readonly Button _planRenewal = new();
    private readonly Button _renewNow = new();
    private readonly Button _renewBatch = new();
    private readonly Button _runAcme = new();
    private readonly Button _openHandoff = new();

    private CcsCertificateFile? SelectedStoreFileQuiet() => _ccsFiles.CurrentRow?.DataBoundItem as CcsCertificateFile;

    private CcsCertificateFile? SelectedStoreFile()
    {
        if (SelectedStoreFileQuiet() is { } file) return file;
        Notify("Select a store file in the Store files grid first.", "Nothing selected");
        return null;
    }

    private bool RequireStoreFolder(CcsState state, string action)
    {
        if (state.StorePath.Length > 0 && state.StoreReadable) return true;
        Refuse($"The CCS store folder is not configured or cannot be read, so a store file cannot be {action}.", "CCS store unavailable");
        return false;
    }

    private static string CertificateLines(string subject, string thumbprint, string expiry) =>
        $"Certificate: {subject}{Environment.NewLine}Thumbprint: {thumbprint}{Environment.NewLine}Expires: {expiry}{Environment.NewLine}";

    private static string DescribeCcsFileChange(CcsFileChangePreview preview, string effect)
    {
        var fileLines = preview.NewName.Length > 0
            ? $"Current file: {preview.FileName}{Environment.NewLine}New name: {preview.NewName}{Environment.NewLine}"
            : $"File: {preview.FileName}{Environment.NewLine}";
        var certificate = preview.CertificateInspected ? CertificateLines(preview.Subject, preview.Thumbprint, preview.Expiry) : "";
        if (preview.CertificateNote.Length > 0) certificate += preview.CertificateNote + Environment.NewLine;
        return $"Store folder: {preview.StorePath}{Environment.NewLine}{fileLines}{certificate}{Environment.NewLine}{effect}{Environment.NewLine}{Environment.NewLine}Bindings are not modified. Continue?";
    }

    private void BuildCcsTab()
    {
        _ccsTab.Padding = new Padding(4);
        _ccsStatus.Text = "Central Certificate Store state has not been read yet.";
        _ccsStatus.Cursor = Cursors.Hand;
        _ccsStatus.Click += (_, _) => ShowFullText("Central Certificate Store Status", _ccsStatus.Text);
        var ccsBanner = GridHelper.CreateBanner(_ccsStatus);

        var ccsBindingsCaption = new Label { AutoSize = true, Anchor = AnchorStyles.Left, Margin = new Padding(8, 4, 8, 4), Text = "CCS bindings: the store file IIS will try to load for each host name (read-only)" };
        var ccsFilesCaption = new Label { Text = "Store files: what is on disk and whether each filename matches its certificate" };
        GridHelper.Configure(_ccsBindings);
        GridHelper.Configure(_ccsFiles);
        GridHelper.AttachRowTone<CcsBindingResolution>(_ccsBindings, r => r.Ok ? RowTone.Good : RowTone.Bad);
        GridHelper.AttachRowTone<CcsCertificateFile>(_ccsFiles, f =>
            f.Status.Contains("Expired", StringComparison.OrdinalIgnoreCase) || f.Status.Contains("No private key", StringComparison.OrdinalIgnoreCase) || f.Status.Contains("Unreadable", StringComparison.OrdinalIgnoreCase)
                ? RowTone.Bad
                : f.Naming.StartsWith("Does not match", StringComparison.OrdinalIgnoreCase) || f.Status.Length > 0
                    ? RowTone.Warn
                    : RowTone.Good);

        _fixCcsFileName.Text = "Fix selected name…"; _fixCcsFileName.Click += (_, _) => RenameCcsStoreFile();
        _removeCcsFile.Text = "Remove orphan file…"; _removeCcsFile.Click += (_, _) => RemoveCcsOrphanFile();
        var ccsFileDetails = new Button { Text = "Details…" }; ccsFileDetails.Click += (_, _) => InspectSelectedCcsFile();
        var openCcsFolder = new Button { Text = "Open folder" }; openCcsFolder.Click += (_, _) => OpenFolderInExplorer(_ccsLatest.StorePath, "CCS store folder");
        var storeFileBar = GridHelper.CreateCaptionActionBar(ccsFilesCaption, DockStyle.Fill, shaded: false, _removeCcsFile, _fixCcsFileName, openCcsFolder, ccsFileDetails);

        var ccsFileFilterBar = GridHelper.CreateFilterBar("Filter CCS store files by filename, subject, DNS name, or status…", out _ccsFileFilter);
        _ccsFileFilter.TextChanged += (_, _) => ApplyCcsFilesFilter();

        var ccsLayout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 5 };
        ccsLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        ccsLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 42));
        ccsLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        ccsLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        ccsLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 58));
        ccsLayout.Controls.Add(ccsBindingsCaption, 0, 0);
        ccsLayout.Controls.Add(_ccsBindings, 0, 1);
        ccsLayout.Controls.Add(storeFileBar, 0, 2);
        ccsLayout.Controls.Add(ccsFileFilterBar, 0, 3);
        ccsLayout.Controls.Add(_ccsFiles, 0, 4);
        _ccsTab.Controls.Add(ccsLayout);
        _ccsTab.Controls.Add(ccsBanner);

        var ccsNote = new Label
        {
            Text = "Changes need Administrator. Passwords travel as SecureString and are never logged."
        };
        _ccsConfigure.Text = "Configure / enable CCS…"; _ccsConfigure.Click += (_, _) => EnableOrConfigureCcs();
        _ccsDisable.Text = "Disable CCS"; _ccsDisable.Click += (_, _) => DisableCcs();
        _ccsRefreshCcs.Text = "Re-read CCS state"; _ccsRefreshCcs.Click += (_, _) => ReReadCcsState();
        _ccsImportFile.Text = "Import store file…"; _ccsImportFile.Click += (_, _) => ImportCcsStoreFile();
        var ccsBar = GridHelper.CreateCaptionActionBar(ccsNote, DockStyle.Bottom, shaded: true, _ccsRefreshCcs, _ccsConfigure, _ccsImportFile, _ccsDisable);
        _ccsTab.Controls.Add(ccsBar);
    }

    private void BuildRenewalsTab()
    {
        _renewalTab.Padding = new Padding(4);
        _renewalState.Text = "Renewal posture (read-only) has not been read yet.";
        _renewalState.Cursor = Cursors.Hand;
        _renewalState.Click += (_, _) => ShowFullText("Renewal Posture Summary", _renewalState.Text);
        var renewalBanner = GridHelper.CreateBanner(_renewalState);

        var renewalFilterBar = GridHelper.CreateFilterBar("Filter renewal posture by site, host, verdict, or handoff status…", out _renewalFilter);
        _renewalFilter.TextChanged += (_, _) => ApplyRenewalFilter();
        GridHelper.Configure(_renewal);
        GridHelper.Configure(_handoffGrid);
        GridHelper.AttachRowTone<RenewalRow>(_renewal, r =>
            r.SortRank == 0 ? RowTone.Bad
            : r.SortRank is 1 or 2 ? RowTone.Warn
            : r.HandoffReady ? RowTone.Good
            : RowTone.Normal);
        GridHelper.AttachRowTone<RenewalHandoffFile>(_handoffGrid, f => f.Usable ? RowTone.Good : RowTone.Warn);

        _handoffCaption.Text = $"Handoff folder PFX files: {_settings.HandoffFolder}";
        _openHandoff.Text = "Open handoff folder"; _openHandoff.Click += (_, _) => OpenFolderInExplorer(_settings.HandoffFolder, "Renewal handoff folder");
        var inspectHandoffBtn = new Button { Text = "Inspect handoff PFX…" }; inspectHandoffBtn.Click += (_, _) => InspectSelectedHandoffFile();
        var handoffHeader = GridHelper.CreateCaptionActionBar(_handoffCaption, DockStyle.Fill, shaded: false, inspectHandoffBtn, _openHandoff);

        var renewalLayout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 4 };
        renewalLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        renewalLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 64));
        renewalLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        renewalLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 36));
        renewalLayout.Controls.Add(renewalFilterBar, 0, 0);
        renewalLayout.Controls.Add(_renewal, 0, 1);
        renewalLayout.Controls.Add(handoffHeader, 0, 2);
        renewalLayout.Controls.Add(_handoffGrid, 0, 3);
        _renewalTab.Controls.Add(renewalLayout);
        _renewalTab.Controls.Add(renewalBanner);

        var renewalNote = new Label
        {
            Text = "Plans validate handoff PFX files without modifying IIS or the handoff folder."
        };
        _renewBatch.Text = "Renew all ready…"; _renewBatch.Click += (_, _) => OpenBatchRenewal();
        _renewNow.Text = "Renew from handoff…"; _renewNow.Click += (_, _) => RenewFromHandoff();
        _planRenewal.Text = "Plan renewal (dry run)…"; _planRenewal.Click += (_, _) => PlanRenewal();
        _runAcme.Text = "Open ACME client…"; _runAcme.Click += (_, _) => OpenAcmeClient();
        var renewalBar = GridHelper.CreateCaptionActionBar(renewalNote, DockStyle.Bottom, shaded: true, _runAcme, _planRenewal, _renewNow, _renewBatch);
        _renewalTab.Controls.Add(renewalBar);
    }

    private async void ImportCcsStoreFile()
    {
        if (!CanChangeCcs()) return;
        var state = _ccsLatest;
        if (!RequireStoreFolder(state, "written")) return;

        var host = _ccsBindings.CurrentRow?.DataBoundItem is CcsBindingResolution selected ? selected.HostName : "";
        using var dialog = new CcsStoreFileDialog(state.StorePath, host);
        if (dialog.ShowDialog(this) != DialogResult.OK) return;

        var password = dialog.PfxPassword;
        try
        {
            var preview = await Task.Run(() =>
                _ccsFileService.Inspect(dialog.StoreFile, dialog.HostName, state.StorePath, password));

            if (IsDisposed) return;
            if (!preview.Ok)
            {
                Refuse(preview.Error, "Store file not usable");
                return;
            }

            var previewText =
                $"Store folder: {preview.StorePath}{Environment.NewLine}" +
                $"Host name: {preview.HostName}{Environment.NewLine}" +
                $"Store file: {preview.FileName} (new file){Environment.NewLine}" +
                CertificateLines(preview.Subject, preview.Thumbprint, preview.Expiry) +
                Environment.NewLine +
                "Existing files are never overwritten by manual imports. The backup records that this import created the new file." +
                $"{Environment.NewLine}{Environment.NewLine}Bindings are not modified. Continue?";

            if (!Confirm("Write the CCS store file", previewText)) return;

            await RunGuardedWriteAsync(
                $"Writing {preview.FileName}…",
                () => FromCcs(_ccsFileService.Apply(preview)),
                "The store file was not changed:",
                "Store file write failed",
                "Store file written",
                ["Backups & Rollback can put this one file back.", "Run Verify TLS (SNI) to confirm what clients are now served."],
                journal: new JournalRequest("CCS store file import", preview.FileName));
        }
        finally
        {
            password?.Dispose();
        }
    }

    private async void RenameCcsStoreFile()
    {
        if (!CanChangeCcs()) return;
        if (SelectedStoreFile() is not { } file) return;

        var state = _ccsLatest;
        if (!RequireStoreFolder(state, "renamed")) return;

        var (candidates, err) = _ccsFileService.GetRenameCandidates(file, state.StorePath, _ccsRows);
        if (err.Length > 0)
        {
            Refuse(err, "File name not fixed");
            return;
        }

        var chosen = candidates[0];
        if (candidates.Count > 1)
        {
            using var choice = new RenameChoiceDialog(file.FileName, candidates);
            if (choice.ShowDialog(this) != DialogResult.OK) return;
            chosen = choice.SelectedName;
        }

        var preview = _ccsFileService.InspectRename(file, state.StorePath, _ccsRows, chosen);
        if (!preview.Ok)
        {
            Refuse(preview.Error, "File name not fixed");
            return;
        }

        var effect =
            $"IIS loads a store certificate by file name, so renaming puts the certificate at {preview.NewName}. " +
            "The current file is copied to the backup folder first, the new name is written, then the old name is removed.";

        if (!Confirm("Rename the CCS store file", DescribeCcsFileChange(preview, effect))) return;

        await RunGuardedWriteAsync(
            $"Renaming {preview.FileName} to {preview.NewName}…",
            () => FromCcs(_ccsFileService.Rename(preview)),
            "The store file was not changed:",
            "Store file rename failed",
            "Store file renamed",
                            ["Backups & Rollback undoes this by restoring the old name and removing the new one.", "Run Verify TLS (SNI) to confirm what clients are served."],
                journal: new JournalRequest("CCS store file rename", $"{preview.FileName} -> {preview.NewName}"));
    }

    private async void RemoveCcsOrphanFile()
    {
        if (!CanChangeCcs()) return;
        if (SelectedStoreFile() is not { } file) return;

        var state = _ccsLatest;
        if (!RequireStoreFolder(state, "removed")) return;

        if (!state.Enabled)
        {
            Refuse("Removing a file needs the CCS state confirmed as enabled.", "CCS state not confirmed");
            return;
        }

        var preview = _ccsFileService.InspectRemove(file, state.StorePath, _ccsRows);
        if (!preview.Ok)
        {
            Refuse(preview.Error, "File not removed");
            return;
        }

        var effect = "No CCS binding in the last read of IIS looks for or resolves to this file. It is copied to the backup folder and then removed.";
        if (!Confirm("Remove the CCS store file", DescribeCcsFileChange(preview, effect))) return;

        await RunGuardedWriteAsync(
            $"Removing {preview.FileName}…",
            () => FromCcs(_ccsFileService.Remove(preview)),
            "The store file was not changed:",
            "Store file removal failed",
            "Store file removed",
                            ["Backups & Rollback copies the file back."],
                journal: new JournalRequest("CCS store file removal", preview.FileName));
    }

    private void PlanRenewal()
    {
        if (_renewal.CurrentRow?.DataBoundItem is not RenewalRow row)
        {
            Notify("Select a binding in Renewal Posture first.", "Nothing selected");
            return;
        }

        var plan = _renewalRuns.Preview(row, _ccsLatest, new HandoffFolderProvider(_renewalHandoff, _settings.HandoffFolder));
        if (!plan.Ready && plan.Error.Contains("needs a password", StringComparison.OrdinalIgnoreCase))
        {
            using var pwdDlg = new SecurePasswordDialog("Handoff PFX password", "The handoff PFX is password-protected. Enter its password to inspect the dry-run plan:");
            if (pwdDlg.ShowDialog(this) == DialogResult.OK)
            {
                using var pwd = pwdDlg.Password;
                plan = _renewalRuns.Preview(row, _ccsLatest, new HandoffFolderProvider(_renewalHandoff, _settings.HandoffFolder, pwd), pwd);
            }
        }

        using var dialog = new RenewalPlanDialog(plan);
        dialog.ShowDialog(this);
    }

    private void OpenBatchRenewal()
    {
        if (!CanChangeBinding()) return;
        using var dlg = new BatchRenewalDialog(
            _renewalRows,
            _bindingRows,
            _ccsLatest,
            _settings.HandoffFolder,
            _renewalRuns,
            _renewalHandoff,
            _tlsProbe);
        dlg.ShowDialog(this);
        if (dlg.AnyCommitted)
            RefreshData();
    }

    private async void RenewFromHandoff()
    {
        if (!CanChangeBinding()) return;

        if (_renewal.CurrentRow?.DataBoundItem is not RenewalRow row)
        {
            Notify("Select a binding in Renewal Posture first.", "Nothing selected");
            return;
        }

        var state = _ccsLatest;
        SecureString? pfxPassword = null;

        try
        {
            var provider = new HandoffFolderProvider(_renewalHandoff, _settings.HandoffFolder);
            var plan = _renewalRuns.Preview(row, state, provider);

            if (!plan.Ready && plan.Error.Contains("needs a password", StringComparison.OrdinalIgnoreCase))
            {
                using var pwdDlg = new SecurePasswordDialog("Handoff PFX password", "The handoff PFX is password-protected. Enter its password to plan and commit:");
                if (pwdDlg.ShowDialog(this) != DialogResult.OK) return;
                pfxPassword = pwdDlg.Password;
                provider = new HandoffFolderProvider(_renewalHandoff, _settings.HandoffFolder, pfxPassword);
                plan = _renewalRuns.Preview(row, state, provider, pfxPassword);
            }

            if (!plan.Ready)
            {
                using var reasons = new RenewalPlanDialog(plan);
                reasons.ShowDialog(this);
                return;
            }

            BindingRecord? binding = null;
            if (!row.UsesCcs)
            {
                binding = _bindingRows.FirstOrDefault(b =>
                    b.SiteName.Equals(row.SiteName, StringComparison.OrdinalIgnoreCase) &&
                    b.BindingInformation.Equals(row.BindingInformation, StringComparison.OrdinalIgnoreCase));

                if (binding is null)
                {
                    Refuse("The selected binding is not in the last read of IIS. Refresh the list and plan again.", "Binding not found");
                    return;
                }
            }

            var validated = plan.Steps.Single(s => s.Step == "Validate").Detail;
            var preview = row.UsesCcs
                ? $"Renew {row.HostName} from the handoff folder:{Environment.NewLine}{Environment.NewLine}" +
                  $"Store folder: {state.StorePath}{Environment.NewLine}" +
                  $"Binding: {row.SiteName} {row.BindingInformation} (a renewal changes no binding){Environment.NewLine}" +
                  validated + Environment.NewLine + Environment.NewLine +
                  "The current store file is copied to the backup folder and recorded first; then TLS is probed." +
                  $"{Environment.NewLine}{Environment.NewLine}Continue?"
                : $"Renew {row.HostName} from the handoff folder:{Environment.NewLine}{Environment.NewLine}" +
                  $"Binding: {row.SiteName} {row.BindingInformation} (served from a LocalMachine certificate){Environment.NewLine}" +
                  validated + Environment.NewLine + Environment.NewLine +
                  $"Backup recorded first, then PFX imported into LocalMachine\\{LocalRenewalService.StoreName} and assigned. Continue?";

            if (!Confirm(row.UsesCcs ? "Renew the CCS store file" : "Renew the certificate", preview)) return;

            RenewalCommit? commit = null;
            LocalRenewalResult? local = null;
            TlsProbeResult? postProbe = null;
            BindingRecord? targetBinding = null;
            var writtenThumb = "";

            await RunGuardedWriteAsync(
                $"Renewing {row.HostName} from the handoff folder…",
                () =>
                {
                    if (binding is not null)
                    {
                        local = _renewalRuns.CommitLocal(row, state, provider, binding, pfxPassword);
                        return new WriteReport(local.Ok, local.Error, local.Detail, local.Backup?.RecordName);
                    }
                    commit = _renewalRuns.Commit(row, state, provider, pfxPassword);
                    return FromCcs(commit.Result);
                },
                row.UsesCcs ? "The store file was not changed:" : "",
                "Renewal failed",
                row.UsesCcs ? "Store file renewed" : "Certificate renewed",
                row.UsesCcs
                    ? ["Backups & Rollback restores the file that was there before.", "The handoff PFX is left in the folder."]
                    : ["Backups & Rollback restores the binding's previous certificate and HTTP.sys mapping.", "The handoff PFX is left in the folder."],
                async () =>
                {
                    writtenThumb = row.UsesCcs ? commit?.Thumbprint ?? "" : local?.Thumbprint ?? "";
                    if (writtenThumb.Length == 0) return Array.Empty<string>();

                    targetBinding = _bindingRows.FirstOrDefault(b =>
                                        b.SiteName.Equals(row.SiteName, StringComparison.OrdinalIgnoreCase) &&
                                        b.BindingInformation.Equals(row.BindingInformation, StringComparison.OrdinalIgnoreCase))
                                    ?? binding;

                    if (targetBinding is null)
                        return ["The binding is no longer in the last read, so no TLS probe was made. Run Verify TLS (SNI)."];

                    postProbe = await _tlsProbe.ProbeAsync(targetBinding);
                    _probeCache[BindingIdentity(targetBinding)] = (postProbe, targetBinding.CertificateThumbprint, DateTime.Now);
                    ApplyProbeResult(targetBinding, postProbe, DateTime.Now);
                    ApplyBindingsFilter();
                    RefreshHealthFindings();
                    UpdateRenewalPosture();

                    return
                    [
                        RenewalRunService.DescribeServed(
                            writtenThumb,
                            postProbe,
                            row.UsesCcs ? "the file just written" : "the certificate just assigned",
                            row.UsesCcs ? "the write failed" : "the renewal failed")
                    ];
                },
                journal: new JournalRequest("Renewal commit", $"{row.SiteName} ({row.BindingInformation})"));

            if (!IsDisposed && targetBinding is not null && postProbe is { Succeeded: true } &&
                writtenThumb.Length > 0 &&
                !IisService.Normalize(postProbe.ServedThumbprint).Equals(IisService.Normalize(writtenThumb), StringComparison.Ordinal))
            {
                if (Confirm("IIS may be serving a cached certificate",
                        $"The live TLS probe still saw {postProbe.ServedThumbprint} instead of {writtenThumb}.\n\n" +
                        $"Restart IIS site '{targetBinding.SiteName}' and re-probe TLS now?"))
                {
                    try
                    {
                        var restartMsg = await Task.Run(() => _iis.RestartSite(targetBinding.SiteId, targetBinding.SiteName));
                        var reprobe = await _tlsProbe.ProbeAsync(targetBinding);
                        if (!IsDisposed)
                        {
                            _probeCache[BindingIdentity(targetBinding)] = (reprobe, targetBinding.CertificateThumbprint, DateTime.Now);
                            ApplyProbeResult(targetBinding, reprobe, DateTime.Now);
                            ApplyBindingsFilter();
                            RefreshHealthFindings();
                            UpdateRenewalPosture();
                            Notify($"{restartMsg}\n\n{RenewalRunService.DescribeServed(writtenThumb, reprobe)}", "Re-probe result");
                        }
                    }
                    catch (Exception ex)
                    {
                        if (!IsDisposed)
                            MessageBox.Show(this, ex.Message, "Site restart failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
                    }
                }
            }
        }
        finally
        {
            pfxPassword?.Dispose();
        }
    }

    private void ReReadCcsState()
    {
        if (_ccsBusy || _refreshing) return;
        _ccs.Invalidate();
        RefreshData();
    }

    private async void EnableOrConfigureCcs()
    {
        if (!CanChangeCcs()) return;

        var state = _ccsLatest;
        using var dialog = new CcsSettingsDialog(state);
        if (dialog.ShowDialog(this) != DialogResult.OK) return;

        if (dialog.ClearRequested)
        {
            var clearSnapName = BackupService.ProposeCcsSnapshotFileName();
            if (!Confirm("Clear CCS settings",
                    $"Clear all IIS Central Certificate Store settings (Clear-IISCentralCertProvider -Force)?\n\n" +
                    $"Current CCS configuration will be saved first as {clearSnapName}."))
                return;

            _backup.CreateCcsSnapshot(state, "before clearing CCS settings", clearSnapName);
            await RunCcsTransitionAsync("CCS settings cleared", clearSnapName, _ccsAdmin.Clear, "CCS clear", state.StorePath);
            return;
        }

        var sharePassword = dialog.SharePassword;
        var keyPassword = dialog.PrivateKeyPassword;

        try
        {
            var errors = CcsPreflight.ValidateStorePath(dialog.StorePath);
            if (errors.Count > 0)
            {
                Refuse(string.Join(Environment.NewLine, errors), "Store folder not usable");
                return;
            }

            var alreadyEnabled = state.Enabled;
            var snapshotName = BackupService.ProposeCcsSnapshotFileName();
            var preview =
                $"Store folder: {dialog.StorePath}{Environment.NewLine}" +
                $"Share identity: {(dialog.ShareIdentity.Length > 0 ? dialog.ShareIdentity : "(IIS app pool identity)")}{Environment.NewLine}" +
                $"Share password: {(dialog.HasSharePassword ? "provided" : "not set / unchanged")}{Environment.NewLine}" +
                $"Private-key password: {(dialog.HasPrivateKeyPassword ? "provided" : "not set / unchanged")}{Environment.NewLine}{Environment.NewLine}" +
                (alreadyEnabled
                    ? "CCS is enabled: these settings are applied to the existing store."
                    : "CCS is disabled: it will be enabled with these settings.") +
                $"{Environment.NewLine}{Environment.NewLine}The current CCS configuration is saved first as {snapshotName}.{Environment.NewLine}{Environment.NewLine}Continue?";

            if (!Confirm(alreadyEnabled ? "Review CCS settings" : "Review enabling CCS", preview))
                return;

            CcsBackupRecord snapshot;
            try
            {
                snapshot = _backup.CreateCcsSnapshot(state, alreadyEnabled ? "before reconfiguring CCS" : "before enabling CCS", snapshotName);
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "Could not save CCS snapshot:\n" + ex.Message, "Snapshot failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            await RunCcsTransitionAsync(
                alreadyEnabled ? "CCS settings applied" : "CCS enabled",
                snapshot.RecordName,
                () => _ccsAdmin.EnableOrConfigure(alreadyEnabled, dialog.StorePath, dialog.ShareIdentity, sharePassword, keyPassword),
                alreadyEnabled ? "CCS reconfigure" : "CCS enable",
                dialog.StorePath);
        }
        finally
        {
            sharePassword?.Dispose();
            keyPassword?.Dispose();
        }
    }

    private async void DisableCcs()
    {
        if (!CanChangeCcs()) return;
        if (!_ccsLatest.Enabled)
        {
            Notify("CCS is not confirmed as enabled, so there is nothing to disable.", "CCS not enabled");
            return;
        }

        var snapshotName = BackupService.ProposeCcsSnapshotFileName();
        var impact = CcsPreflight.DescribeDisableImpact(_ccsRows);
        if (!Confirm("Disable CCS",
                impact + Environment.NewLine + Environment.NewLine +
                $"The current CCS configuration is saved first as {snapshotName}." +
                Environment.NewLine + Environment.NewLine + "Disable the central certificate store now?"))
            return;

        CcsBackupRecord snapshot;
        try
        {
            snapshot = _backup.CreateCcsSnapshot(_ccsLatest, "before disabling CCS", snapshotName);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, "Could not save CCS snapshot:\n" + ex.Message, "Snapshot failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return;
        }

        await RunCcsTransitionAsync("CCS disabled", snapshot.RecordName, _ccsAdmin.Disable, "CCS disable", _ccsLatest.StorePath);
    }

    private async Task RunCcsTransitionAsync(
        string successTitle,
        string snapshotRecord,
        Func<CcsAdminResult> action,
        string journalAction,
        string journalTarget)
    {
        _ccsBusy = true;
        _ccs.Invalidate();
        UpdateActionButtons();
        _ccsStatus.Text = "Applying the CCS change…";

        try
        {
            var result = await Task.Run(action);
            var refreshed = false;
            if (_refreshing)
            {
                _refreshPending = true;
            }
            else
            {
                await RunDiscoveryAsync();
                refreshed = true;
            }

            if (IsDisposed) return;

            if (!result.Ok)
            {
                MessageBox.Show(
                    this,
                    "The CCS change failed:" + Environment.NewLine + result.Error + Environment.NewLine + Environment.NewLine +
                    $"Configuration saved before the change: {snapshotRecord}" + Environment.NewLine + Environment.NewLine +
                    (refreshed ? "State re-read afterwards: " + _ccsLatest.Detail : ""),
                    "CCS change failed",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Error);
                _status.Text = "CCS change failed.";
                ChangeJournalService.Record(journalAction, journalTarget, result.Error, "Not applied.", false);
                return;
            }

            ChangeJournalService.Record(journalAction, journalTarget, successTitle,
                refreshed ? _ccsLatest.Detail : "Applied. The CCS state was not re-read.", true);

            Notify(
                successTitle + "." + Environment.NewLine + Environment.NewLine +
                (refreshed ? _ccsLatest.Detail : "The running refresh will show the new state when it finishes.") +
                Environment.NewLine + Environment.NewLine +
                $"Configuration saved before the change: {snapshotRecord} (see Backups & Rollback).",
                successTitle);
        }
        catch (Exception ex)
        {
            if (IsDisposed) return;
            MessageBox.Show(this, ex.Message + $"\n\nConfiguration saved before the change: {snapshotRecord}", "CCS change failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
            _status.Text = "CCS change failed.";
            ChangeJournalService.Record(journalAction, journalTarget, ex.Message, "Not applied.", false);
        }
        finally
        {
            _ccsBusy = false;
            if (!IsDisposed)
            {
                UpdateActionButtons();
                if (_refreshPending && !_refreshing)
                {
                    _refreshPending = false;
                    RefreshData();
                }
            }
        }
    }

    private void OpenAcmeClient()
    {
        var configuredPath = _settings.AcmeClientPath.Trim();
        if (configuredPath.Length == 0)
        {
            if (Confirm("Select an ACME client",
                    "Choose the installed win-acme (wacs.exe) or Certify executable in Settings… before opening it."))
            {
                OpenSettings();
            }
            return;
        }

        string executable;
        try
        {
            executable = Path.GetFullPath(configuredPath);
        }
        catch (Exception ex) when (ex is ArgumentException or IOException or NotSupportedException
                                       or System.Security.SecurityException)
        {
            Refuse($"The configured ACME client path is invalid: {ex.Message}", "Cannot open ACME client");
            return;
        }

        if (!string.Equals(Path.GetExtension(executable), ".exe", StringComparison.OrdinalIgnoreCase))
        {
            Refuse(
                "The configured ACME client must be a Windows executable (.exe). Select wacs.exe or the Certify client executable in Settings…",
                "Cannot open ACME client");
            return;
        }

        if (!File.Exists(executable))
        {
            Refuse(
                $"The configured ACME client was not found at {executable}. Update its path in Settings…",
                "ACME client not found");
            return;
        }

        try
        {
            var workingDirectory = Path.GetDirectoryName(executable);
            if (Process.Start(new ProcessStartInfo
            {
                FileName = executable,
                WorkingDirectory = string.IsNullOrEmpty(workingDirectory)
                    ? Environment.CurrentDirectory
                    : workingDirectory,
                UseShellExecute = true
            }) is null)
            {
                Refuse($"Windows did not start {executable}.", "ACME client failed to start");
                return;
            }

            _status.Text = $"Opened external ACME client: {executable}";
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception
                                       or InvalidOperationException
                                       or ArgumentException
                                       or IOException
                                       or System.Security.SecurityException)
        {
            Refuse($"Could not open {executable}: {ex.Message}", "ACME client failed to start");
        }
    }

    private void InspectSelectedHandoffFile()
    {
        if (_handoffGrid.CurrentRow?.DataBoundItem is not RenewalHandoffFile file)
        {
            Notify("Select a PFX in the Handoff folder list first.", "Nothing selected");
            return;
        }
        var path = string.IsNullOrWhiteSpace(file.FilePath) ? Path.Combine(_settings.HandoffFolder, file.FileName) : file.FilePath;
        InspectPfx(path, $"Handoff PFX: {file.FileName}");
    }

}
