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
    private readonly ToolStripMenuItem _ccsConfigure = new();
    private readonly ToolStripMenuItem _ccsDisable = new();
    private readonly ToolStripMenuItem _ccsRefreshCcs = new();
    private readonly Button _ccsImportFile = new();
    private readonly ToolStripMenuItem _fixCcsFileName = new();
    private readonly ToolStripMenuItem _removeCcsFile = new();
    private readonly Button _planRenewal = new();
    private readonly Button _renewNow = new();
    private readonly ToolStripMenuItem _renewBatch = new();
    private readonly ToolStripMenuItem _runAcme = new();
    private readonly Button _openHandoff = new();
    private TableLayoutPanel? _renewalLayout;
    private Control? _handoffHeader;

    private CcsCertificateFile? SelectedStoreFileQuiet() => _ccsFiles.CurrentRow?.DataBoundItem as CcsCertificateFile;

    private CcsCertificateFile? SelectedStoreFile()
    {
        if (SelectedStoreFileQuiet() is { } file) return file;
                    Notify("Pick a certificate file in the file list first.", "Nothing selected");
        return null;
    }

    private bool RequireStoreFolder(CcsState state, string action)
    {
        if (state.StorePath.Length > 0 && state.StoreReadable) return true;
        Refuse($"The shared certificate folder is not set up or cannot be read, so a file cannot be {action}.", "Shared folder not ready");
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
        _ccsStatus.Text = "The shared certificate folder has not been checked yet.";
        _ccsStatus.Cursor = Cursors.Hand;
        _ccsStatus.Click += (_, _) => ShowFullText("Shared certificate folder", _ccsStatus.Text);
        var ccsBanner = GridHelper.CreateBanner(_ccsStatus);

        var ccsBindingsCaption = new Label { AutoSize = true, Anchor = AnchorStyles.Left, Margin = new Padding(8, 4, 8, 4), Text = "Websites that use the shared folder, and the certificate file IIS looks for (read only)" };
        var ccsFilesCaption = new Label { Text = "Files in the shared folder, and whether each file name matches its certificate" };
        GridHelper.Configure(_ccsBindings);
        GridHelper.Configure(_ccsFiles);
        _ccsBindings.CellFormatting += FormatAdvancedCell;
        _ccsFiles.CellFormatting += FormatAdvancedCell;
        GridHelper.AttachEmptyState(_ccsBindings, () =>
            "No websites use the shared certificate folder.\n\nMost servers put certificates directly on a website instead.");
        GridHelper.AttachEmptyState(_ccsFiles, () =>
            string.IsNullOrWhiteSpace(_ccsFileFilter.Text)
                ? (_ccsLatest.StoreReadable
                    ? "No certificate files are in the shared folder yet.\n\nClick 'Add certificate file…' below to add one."
                    : "The shared certificate folder is not set up, or cannot be read yet.")
                : "No files match your search.\n\nClick 'Clear' or press Esc to show all files.");
        GridHelper.AttachRowTone<CcsBindingResolution>(_ccsBindings, r => r.Ok ? RowTone.Good : RowTone.Bad);
        GridHelper.AttachRowTone<CcsCertificateFile>(_ccsFiles, f =>
            f.Status.Contains("Expired", StringComparison.OrdinalIgnoreCase) || f.Status.Contains("No private key", StringComparison.OrdinalIgnoreCase) || f.Status.Contains("Unreadable", StringComparison.OrdinalIgnoreCase)
                ? RowTone.Bad
                : f.Naming.StartsWith("Does not match", StringComparison.OrdinalIgnoreCase) || f.Status.Length > 0
                    ? RowTone.Warn
                    : RowTone.Good);

        _fixCcsFileName.Text = "Fix the file name…"; _fixCcsFileName.Click += (_, _) => RenameCcsStoreFile();
        _removeCcsFile.Text = "Remove unused file…"; _removeCcsFile.Click += (_, _) => RemoveCcsOrphanFile();
        var ccsFileDetails = new Button { Text = "Certificate details…" }; ccsFileDetails.Click += (_, _) => InspectSelectedCcsFile();
        var ccsExportFiles = new Button { Text = "Export CSV…" }; ccsExportFiles.Click += (_, _) => GridHelper.ExportGridToCsv(_ccsFiles, this, $"CCS-Store-Files-{Environment.MachineName}-{DateTime.Now:yyyyMMdd-HHmm}.csv");
        var openCcsFolder = new ToolStripMenuItem("Open folder"); openCcsFolder.Click += (_, _) => OpenFolderInExplorer(_ccsLatest.StorePath, "Shared certificate folder");
        var ccsFileMoreBtn = CreateMoreToolsButton(_fixCcsFileName, _removeCcsFile, new ToolStripSeparator(), openCcsFolder);
        var storeFileBar = GridHelper.CreateCaptionActionBar(ccsFilesCaption, DockStyle.Fill, shaded: false, ccsFileDetails, ccsExportFiles, ccsFileMoreBtn);

        var ccsFileFilterBar = GridHelper.CreateFilterBar("Search by file name, certificate name, web address, or problem…", out _ccsFileFilter, _ccsTechnical);
        _ccsFileFilter.TextChanged += (_, _) => ApplyCcsFilesFilter();
        _ccsTechnical.CheckedChanged += (_, _) => ApplyCcsFilesFilter();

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
        var ccsHeader = GridHelper.CreatePageHeader(
            "Shared certificate folder (advanced)",
            "A shared folder of certificate files that Windows loads by website name. Most servers do not use this.");
        _ccsTab.Controls.Add(ccsLayout);
        _ccsTab.Controls.Add(ccsBanner);
        _ccsTab.Controls.Add(ccsHeader);

        var ccsNote = new Label
        {
            Text = "Changes need administrator rights. Passwords are never written to the log."
        };
        _ccsConfigure.Text = "Set up the shared folder…"; _ccsConfigure.Click += (_, _) => EnableOrConfigureCcs();
        _ccsDisable.Text = "Turn off the shared folder…"; _ccsDisable.Click += (_, _) => DisableCcs();
        _ccsRefreshCcs.Text = "Check again"; _ccsRefreshCcs.Click += (_, _) => ReReadCcsState();
        _ccsImportFile.Text = "Add certificate file…"; _ccsImportFile.Click += (_, _) => ImportCcsStoreFile();
        var ccsMoreBtn = CreateMoreToolsButton(
            _ccsConfigure, _ccsRefreshCcs, new ToolStripSeparator(), _ccsDisable);
        var ccsBar = GridHelper.CreateCaptionActionBar(ccsNote, DockStyle.Bottom, shaded: true, _ccsImportFile, ccsMoreBtn);
        GridHelper.StylePrimaryButton(_ccsImportFile, minWidth: 145);
        _toolTip.SetToolTip(_ccsImportFile, "Add a certificate file (.pfx) to the shared folder");
        _toolTip.SetToolTip(ccsMoreBtn, "Set up or turn off the shared folder");
        _toolTip.SetToolTip(ccsFileMoreBtn, "More options for the selected file");
        _ccsTab.Controls.Add(ccsBar);
    }

    private void BuildRenewalsTab()
    {
        _renewalTab.Padding = new Padding(4);
        _renewalState.Text = "Certificates to renew have not been checked yet.";
        _renewalState.Cursor = Cursors.Hand;
        _renewalState.Click += (_, _) => ShowFullText("Certificate renewal summary", _renewalState.Text);
        var renewalBanner = GridHelper.CreateBanner(_renewalState);

        var renewalFilterBar = GridHelper.CreateFilterBar("Search by website, web address, or what to do…", out _renewalFilter, _renewalTechnical);
        _renewalFilter.TextChanged += (_, _) => ApplyRenewalFilter();
        _renewalTechnical.CheckedChanged += (_, _) => ApplyRenewalFilter();
        GridHelper.Configure(_renewal);
        GridHelper.Configure(_handoffGrid);
        _renewal.CellFormatting += FormatAdvancedCell;
        _handoffGrid.CellFormatting += FormatAdvancedCell;
        GridHelper.AttachEmptyState(_renewal, () =>
            string.IsNullOrWhiteSpace(_renewalFilter.Text)
                ? "No secure website addresses found yet.\n\nClick 'Check again' at the top to look at the certificates."
                : "No rows match your search.\n\nClick 'Clear' or press Esc to show all rows.");
        GridHelper.AttachEmptyState(_handoffGrid, () =>
            "No new certificate files are waiting yet.\n\nYour certificate provider app (such as win-acme or Certify) must save new certificate files in this folder. Then click 'Check again' at the top.");
        GridHelper.AttachRowTone<RenewalRow>(_renewal, r =>
            r.SortRank == 0 ? RowTone.Bad
            : r.SortRank is 1 or 2 ? RowTone.Warn
            : r.HandoffReady ? RowTone.Good
            : RowTone.Normal);
        GridHelper.AttachRowTone<RenewalHandoffFile>(_handoffGrid, f => f.Usable ? RowTone.Good : RowTone.Warn);

        _handoffCaption.Text = $"Folder for new certificate files: {_settings.HandoffFolder}";
        _openHandoff.Text = "Open folder"; _openHandoff.Click += (_, _) => OpenFolderInExplorer(_settings.HandoffFolder, "Renewal handoff folder");
        var inspectHandoffBtn = new Button { Text = "Certificate details…" }; inspectHandoffBtn.Click += (_, _) => InspectSelectedHandoffFile();
        _handoffHeader = GridHelper.CreateCaptionActionBar(_handoffCaption, DockStyle.Fill, shaded: false, inspectHandoffBtn, _openHandoff);

        _renewalLayout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 4 };
        _renewalLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        _renewalLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 64));
        _renewalLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        _renewalLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 36));
        _renewalLayout.Controls.Add(renewalFilterBar, 0, 0);
        _renewalLayout.Controls.Add(_renewal, 0, 1);
        _renewalLayout.Controls.Add(_handoffHeader, 0, 2);
        _renewalLayout.Controls.Add(_handoffGrid, 0, 3);
        var renewalHeader = GridHelper.CreatePageHeader(
            "Renew certificates",
            "Certificates that are old or will expire soon, and the new certificate files waiting to be used. Preview first, then apply.");
        _renewalTab.Controls.Add(_renewalLayout);
        _renewalTab.Controls.Add(renewalBanner);
        _renewalTab.Controls.Add(renewalHeader);

        var renewalNote = new Label
        {
            Text = "A preview changes nothing. New files stay in the folder until you apply them."
        };
        _renewBatch.Text = "Use all ready certificates…"; _renewBatch.Click += (_, _) => OpenBatchRenewal();
        _renewNow.Text = "Use the new certificate…"; _renewNow.Click += (_, _) => RenewFromHandoff();
        _planRenewal.Text = "Preview a renewal…"; _planRenewal.Click += (_, _) => PlanRenewal();
        _runAcme.Text = "Open certificate provider app…"; _runAcme.Click += (_, _) => OpenAcmeClient();
        var renewalExportBtn = new Button { Text = "Export CSV…" }; renewalExportBtn.Click += (_, _) => GridHelper.ExportGridToCsv(_renewal, this, $"Certificate-Renewals-{Environment.MachineName}-{DateTime.Now:yyyyMMdd-HHmm}.csv");
        var renewalRoadmapItem = new ToolStripMenuItem("Visual Expiry Roadmap (30/60/90d)…"); renewalRoadmapItem.Click += (_, _) => OpenExpiryRoadmap();
        var renewalMoreBtn = CreateMoreToolsButton(_renewBatch, renewalRoadmapItem, _runAcme);
        var renewalBar = GridHelper.CreateCaptionActionBar(
            renewalNote, DockStyle.Bottom, shaded: true, _planRenewal, renewalExportBtn, renewalMoreBtn, _renewNow);
        GridHelper.StylePrimaryButton(_renewNow, minWidth: 180);
        _toolTip.SetToolTip(_renewNow, "Puts the new certificate file in place for the selected website");
        _toolTip.SetToolTip(_planRenewal, "Shows what a renewal would do, without changing anything");
        _toolTip.SetToolTip(renewalMoreBtn, "More renewal options for staff");
        _renewalTab.Controls.Add(renewalBar);
        UpdateRenewalsLayoutVisibility();
    }

    private void UpdateRenewalsLayoutVisibility()
    {
        if (_renewalLayout is null) return;
        var showHandoff = !_easyMode || _handoffInventory.Files.Count > 0;
        if (_handoffHeader is not null) _handoffHeader.Visible = showHandoff;
        _handoffGrid.Visible = showHandoff;
        _renewalLayout.RowStyles[1].Height = showHandoff ? 64 : 100;
        _renewalLayout.RowStyles[3].Height = showHandoff ? 36 : 0;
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

            if (!Confirm("Add the certificate file to the shared folder", previewText)) return;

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

        if (!Confirm("Rename the shared folder file", DescribeCcsFileChange(preview, effect))) return;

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
            Refuse("The shared folder must be confirmed as on before a file can be removed.", "Shared folder state not confirmed");
            return;
        }

        var preview = _ccsFileService.InspectRemove(file, state.StorePath, _ccsRows);
        if (!preview.Ok)
        {
            Refuse(preview.Error, "File not removed");
            return;
        }

        var effect = "No CCS binding in the last read of IIS looks for or resolves to this file. It is copied to the backup folder and then removed.";
        if (!Confirm("Remove the unused file", DescribeCcsFileChange(preview, effect))) return;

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
            Notify("Pick a website in the list first.", "Nothing selected");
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
            Notify("Pick a website in the list first.", "Nothing selected");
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
                    Refuse("The chosen website is not in the last list from IIS. Click 'Check again' and try again.", "Website not found");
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

            if (!Confirm(row.UsesCcs ? "Put the new shared folder file in place" : "Put the new certificate in place", preview)) return;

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
                if (Confirm("The website may still show the old certificate",
                        $"The live check still saw {postProbe.ServedThumbprint} instead of {writtenThumb}.\n\n" +
                        $"Restart the website '{targetBinding.SiteName}' and test again now?"))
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
                            Notify($"{restartMsg}\n\n{RenewalRunService.DescribeServed(writtenThumb, reprobe)}", "Test result");
                        }
                    }
                    catch (Exception ex)
                    {
                        if (!IsDisposed)
                            MessageBox.Show(this, ex.Message, "Could not restart the website", MessageBoxButtons.OK, MessageBoxIcon.Error);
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
            if (!Confirm("Turn off and clear the shared folder",
                    $"Remove all shared certificate folder settings (turn it off and remove the folder path, user, and passwords)?\n\n" +
                    $"MICRO saves the current settings first as {clearSnapName}."))
                return;

            _backup.CreateCcsSnapshot(state, "before clearing CCS settings", clearSnapName);
            await RunCcsTransitionAsync("Shared folder settings cleared", clearSnapName, _ccsAdmin.Clear, "CCS clear", state.StorePath);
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
                $"Shared folder: {dialog.StorePath}{Environment.NewLine}" +
                $"Windows user for the folder: {(dialog.ShareIdentity.Length > 0 ? dialog.ShareIdentity : "(the IIS website user)")}{Environment.NewLine}" +
                $"Folder password: {(dialog.HasSharePassword ? "provided" : "not set / unchanged")}{Environment.NewLine}" +
                $"Certificate key password: {(dialog.HasPrivateKeyPassword ? "provided" : "not set / unchanged")}{Environment.NewLine}{Environment.NewLine}" +
                (alreadyEnabled
                    ? "The shared folder is on. These settings replace the current ones."
                    : "The shared folder is off. It will be turned on with these settings.") +
                $"{Environment.NewLine}{Environment.NewLine}MICRO saves the current settings first as {snapshotName}.{Environment.NewLine}{Environment.NewLine}Continue?";

            if (!Confirm(alreadyEnabled ? "Check the shared folder settings" : "Check before turning on the shared folder", preview))
                return;

            CcsBackupRecord snapshot;
            try
            {
                snapshot = _backup.CreateCcsSnapshot(state, alreadyEnabled ? "before reconfiguring CCS" : "before enabling CCS", snapshotName);
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "Could not save the shared folder settings:\n" + ex.Message, "Settings not saved", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            await RunCcsTransitionAsync(
                alreadyEnabled ? "Shared folder settings saved" : "Shared folder turned on",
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
            Notify("The shared folder is not on, so there is nothing to turn off.", "Shared folder is off");
            return;
        }

        var snapshotName = BackupService.ProposeCcsSnapshotFileName();
        var impact = CcsPreflight.DescribeDisableImpact(_ccsRows);
        if (!Confirm("Turn off the shared folder",
                impact + Environment.NewLine + Environment.NewLine +
                $"MICRO saves the current settings first as {snapshotName}." +
                Environment.NewLine + Environment.NewLine + "Turn off the shared certificate folder now?"))
            return;

        CcsBackupRecord snapshot;
        try
        {
            snapshot = _backup.CreateCcsSnapshot(_ccsLatest, "before disabling CCS", snapshotName);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, "Could not save the shared folder settings:\n" + ex.Message, "Settings not saved", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return;
        }

        await RunCcsTransitionAsync("Shared folder turned off", snapshot.RecordName, _ccsAdmin.Disable, "CCS disable", _ccsLatest.StorePath);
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
        _ccsStatus.Text = "Applying the shared folder change…";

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
                    "The shared folder change failed:" + Environment.NewLine + result.Error + Environment.NewLine + Environment.NewLine +
                    $"Settings saved before the change: {snapshotRecord}" + Environment.NewLine + Environment.NewLine +
                    (refreshed ? "Now: " + DescribeCcsPlain(_ccsLatest, _ccsFileRows, _ccsRows) : ""),
                    "Shared folder change failed",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Error);
                _status.Text = "Shared folder change failed.";
                ChangeJournalService.Record(journalAction, journalTarget, result.Error, "Not applied.", false);
                return;
            }

            ChangeJournalService.Record(journalAction, journalTarget, successTitle,
                refreshed ? _ccsLatest.Detail : "Applied. The state was not read again.", true);

            Notify(
                successTitle + "." + Environment.NewLine + Environment.NewLine +
                (refreshed ? DescribeCcsPlain(_ccsLatest, _ccsFileRows, _ccsRows) : "The running refresh will show the new state when it finishes.") +
                Environment.NewLine + Environment.NewLine +
                $"Settings saved before the change: {snapshotRecord} (see 'Undo a change').",
                successTitle);
        }
        catch (Exception ex)
        {
            if (IsDisposed) return;
            MessageBox.Show(this, ex.Message + $"\n\nSettings saved before the change: {snapshotRecord}", "Shared folder change failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
            _status.Text = "Shared folder change failed.";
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
            if (Confirm("Choose your certificate provider app",
                    "Choose the installed win-acme (wacs.exe) or Certify app in Settings… before opening it."))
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
            Notify("Pick a new certificate file in the list first.", "Nothing selected");
            return;
        }
        var path = string.IsNullOrWhiteSpace(file.FilePath) ? Path.Combine(_settings.HandoffFolder, file.FileName) : file.FilePath;
        InspectPfx(path, $"Handoff PFX: {file.FileName}");
    }

}
