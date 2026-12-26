using System.Security;
using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;
using MicronIISSSLManager.UI;

namespace MicronIISSSLManager;

public sealed partial class MainForm
{
    private readonly RollbackService _rollback = new();
    private readonly FarmInventoryService _farmService = new();
    private readonly DataGridView _backups = new();
    private readonly DataGridView _ccsSnapshots = new();
    private readonly DataGridView _ccsFileBackups = new();
    private readonly DataGridView _farmGrid = new();
    private TextBox _farmFilter = null!;
    private readonly TextBox _farmServersBox = new() { Width = 420, PlaceholderText = "e.g. localhost, web02, web03.corp.local (comma-separated)" };
    private readonly Label _backupLabel = new();
    private readonly Label _farmState = new();
    private readonly Button _restore = new();
    private readonly ToolStripMenuItem _pruneBackups = new();
    private readonly ToolStripMenuItem _openBackupFolder = new();
    private readonly Button _restoreCcsSnapshot = new();
    private readonly Button _restoreCcsFile = new();
    private readonly Button _auditFarm = new();
    private readonly Button _probeFarmNodes = new();
    private readonly Button _fixFarmDrift = new();
    private readonly ToolStripMenuItem _exportFarmCsv = new();
    private TableLayoutPanel? _backupLayout;
    private Control? _ccsSnapBar;
    private Control? _ccsFileBar;

    private void BuildBackupsTab()
    {
        _backupTab.Padding = new Padding(4);
        _backupLabel.Text = $"Saved changes are kept here: {_backup.BackupFolder}";
        _restore.Text = "Put this change back…"; _restore.Click += (_, _) => RollBackSelected();
        _pruneBackups.Text = "Delete very old saved changes…"; _pruneBackups.Click += (_, _) => PruneOldBackups();
        _openBackupFolder.Text = "Open backup folder"; _openBackupFolder.Click += (_, _) => OpenFolderInExplorer(_backup.BackupFolder, "Backup folder");
        var backupExportBtn = new Button { Text = "Export CSV…" }; backupExportBtn.Click += (_, _) => GridHelper.ExportGridToCsv(_backups, this, $"Saved-Changes-{Environment.MachineName}-{DateTime.Now:yyyyMMdd-HHmm}.csv");
        var backupMoreBtn = CreateMoreToolsButton(_pruneBackups, _openBackupFolder);
        var backupBar = GridHelper.CreateCaptionActionBar(_backupLabel, DockStyle.Top, shaded: true, _restore, backupExportBtn, backupMoreBtn);
        _toolTip.SetToolTip(_restore, "Puts the selected website or address back the way it was before the change");
        _toolTip.SetToolTip(backupMoreBtn, "More options for saved changes");
        _backupTechnical.CheckedChanged += (_, _) => ApplyBackupColumns();

        GridHelper.Configure(_backups);
        GridHelper.Configure(_ccsSnapshots);
        GridHelper.Configure(_ccsFileBackups);
        _backups.CellFormatting += FormatAdvancedCell;
        _ccsSnapshots.CellFormatting += FormatAdvancedCell;
        _ccsFileBackups.CellFormatting += FormatAdvancedCell;
        GridHelper.AttachEmptyState(_backups, () =>
            "No website changes are saved yet.\n\nMICRO saves a change here before it changes a certificate or adds or removes a website address.");
        GridHelper.AttachEmptyState(_ccsSnapshots, () =>
            "No shared folder settings are saved yet.");
        GridHelper.AttachEmptyState(_ccsFileBackups, () =>
            "No shared folder file changes are saved yet.");
        GridHelper.AttachRowTone<BindingBackupRecord>(_backups, b => b.Restorable.StartsWith("Ready", StringComparison.Ordinal) ? RowTone.Good : RowTone.Warn);
        GridHelper.AttachRowTone<CcsFileBackupRecord>(_ccsFileBackups, b => b.Restorable.StartsWith("Ready", StringComparison.Ordinal) ? RowTone.Good : RowTone.Bad);

        var ccsSnapCaption = new Label { Text = "Shared folder settings: saved before a change" };
        _restoreCcsSnapshot.Text = "Put these settings back…"; _restoreCcsSnapshot.Click += (_, _) => RestoreCcsSnapshot();
        _ccsSnapBar = GridHelper.CreateCaptionActionBar(ccsSnapCaption, DockStyle.Fill, shaded: false, _restoreCcsSnapshot);

        var ccsFileCaption = new Label { Text = "Shared folder files: saved before a file was added, renamed, or removed" };
        _restoreCcsFile.Text = "Put this file back…"; _restoreCcsFile.Click += (_, _) => RestoreCcsFileBackup();
        _ccsFileBar = GridHelper.CreateCaptionActionBar(ccsFileCaption, DockStyle.Fill, shaded: false, _restoreCcsFile);

        _backupLayout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 6 };
        _backupLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        _backupLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 36));
        _backupLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        _backupLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 28));
        _backupLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        _backupLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 36));
        _backupLayout.Controls.Add(new Label { AutoSize = true, Anchor = AnchorStyles.Left, Margin = new Padding(8, 4, 8, 4), Text = "Website changes: saved before a certificate or address change. Pick one and click 'Put this change back…'." }, 0, 0);
        _backupLayout.Controls.Add(_backups, 0, 1);
        _backupLayout.Controls.Add(_ccsSnapBar, 0, 2);
        _backupLayout.Controls.Add(_ccsSnapshots, 0, 3);
        _backupLayout.Controls.Add(_ccsFileBar, 0, 4);
        _backupLayout.Controls.Add(_ccsFileBackups, 0, 5);
        var backupHeader = GridHelper.CreatePageHeader(
            "Undo a change",
            "Every change MICRO makes is saved here first. Pick a saved change and click 'Put this change back…'.",
            _backupTechnical);
        _backupTab.Controls.Add(_backupLayout);
        _backupTab.Controls.Add(backupBar);
        _backupTab.Controls.Add(backupHeader);
        GridHelper.StylePrimaryButton(_restore, minWidth: 165);
        UpdateBackupsLayoutVisibility();
    }

    private void UpdateBackupsLayoutVisibility()
    {
        if (_backupLayout is null) return;
        var showCcsBackups = !_easyMode || _ccsSnapshotRows.Count > 0 || _ccsFileBackupRows.Count > 0;
        if (_ccsSnapBar is not null) _ccsSnapBar.Visible = showCcsBackups;
        _ccsSnapshots.Visible = showCcsBackups;
        if (_ccsFileBar is not null) _ccsFileBar.Visible = showCcsBackups;
        _ccsFileBackups.Visible = showCcsBackups;
        _backupTechnical.Visible = !_easyMode;

        _backupLayout.RowStyles[1].Height = showCcsBackups ? 36 : 100;
        _backupLayout.RowStyles[3].Height = showCcsBackups ? 28 : 0;
        _backupLayout.RowStyles[5].Height = showCcsBackups ? 36 : 0;
    }

    private void BuildFarmTab()
    {
        _farmTab.Padding = new Padding(4);
        _farmState.Text = "Type server names separated by commas, then click 'Check servers now'.";
        var farmBanner = GridHelper.CreateBanner(_farmState);
        _farmServersBox.Text = string.IsNullOrWhiteSpace(_settings.RemoteServers) ? Environment.MachineName : _settings.RemoteServers;
        _auditFarm.Text = "Check servers now"; _auditFarm.Click += (_, _) => RunFarmAudit();
        _probeFarmNodes.Text = "Test Every Node Directly"; _probeFarmNodes.Click += async (_, _) => await RunDirectFarmTlsProbeAsync();
        _fixFarmDrift.Text = "Fix drift across servers…"; _fixFarmDrift.Click += (_, _) => FixFarmDrift();
        _exportFarmCsv.Text = "Save list to a file…"; _exportFarmCsv.Click += (_, _) => ExportFarmCsv();
        var farmSaveItem = new ToolStripMenuItem("Save server list"); farmSaveItem.Click += (_, _) => SaveFarmServers();
        var farmPdfItem = new ToolStripMenuItem("Save Farm Compliance PDF Report…"); farmPdfItem.Click += (_, _) => ExportFarmPdf();
        var farmMoreBtn = CreateMoreToolsButton(farmSaveItem, _exportFarmCsv, farmPdfItem);
        var farmServerBar = GridHelper.CreateActionFlowBar(
            DockStyle.Top,
            FlowDirection.LeftToRight,
            new Label { Text = "Server names:", AutoSize = true, Margin = new Padding(0, 8, 6, 0) },
            _farmServersBox,
            _auditFarm,
            _probeFarmNodes,
            _fixFarmDrift,
            farmMoreBtn);
        var farmFilterBar = GridHelper.CreateFilterBar("Search by server, website, web address, or result…", out _farmFilter, _farmTechnical);
        _farmFilter.TextChanged += (_, _) => ApplyFarmFilter();
        _farmTechnical.CheckedChanged += (_, _) => ApplyFarmFilter();
        GridHelper.Configure(_farmGrid);
        _farmGrid.CellFormatting += FormatAdvancedCell;
        GridHelper.AttachEmptyState(_farmGrid, () =>
            string.IsNullOrWhiteSpace(_farmFilter.Text)
                ? "Type one or more server names above (for example: localhost, web02), then click 'Check servers now' to compare certificates across servers."
                : "No rows match your search.\n\nClick 'Clear' or press Esc to show all rows.");
        GridHelper.AttachRowTone<FarmBindingRow>(_farmGrid, r =>
            r.Consistency.StartsWith("DRIFT", StringComparison.OrdinalIgnoreCase) ||
            r.DirectTlsStatus.StartsWith("NODE MISMATCH", StringComparison.OrdinalIgnoreCase) ||
            r.DirectTlsStatus.StartsWith("Failed", StringComparison.OrdinalIgnoreCase) ||
            r.CertificateStatus.Contains("Expired", StringComparison.OrdinalIgnoreCase) ||
            r.CertificateStatus.StartsWith("Query failed", StringComparison.OrdinalIgnoreCase)
                ? RowTone.Bad
                : r.Consistency.StartsWith("Present on", StringComparison.OrdinalIgnoreCase) ||
                  r.DirectTlsStatus.StartsWith("Chain", StringComparison.OrdinalIgnoreCase) ||
                  r.CertificateStatus.Contains("Expires within", StringComparison.OrdinalIgnoreCase)
                    ? RowTone.Warn
                    : RowTone.Good);
        var farmHeader = GridHelper.CreatePageHeader(
            "Other servers (advanced)",
            "Compare certificates with other web servers. Type server names, then click 'Check servers now'.");
        _farmTab.Controls.Add(_farmGrid);
        _farmTab.Controls.Add(farmFilterBar);
        _farmTab.Controls.Add(farmServerBar);
        _farmTab.Controls.Add(farmBanner);
        _farmTab.Controls.Add(farmHeader);
        GridHelper.StylePrimaryButton(_auditFarm, minWidth: 160);
        GridHelper.StyleButton(_probeFarmNodes, minWidth: 175);
        GridHelper.StyleButton(_fixFarmDrift, minWidth: 180);
        _toolTip.SetToolTip(_auditFarm, "Reads the website certificates on each server and compares them");
        _toolTip.SetToolTip(_probeFarmNodes, "Connects directly to each server IP via TLS SNI (bypassing load balancers) to verify every backend node");
        _toolTip.SetToolTip(_fixFarmDrift, "Aligns mismatched certificates across CCS or farm IIS servers");
        _toolTip.SetToolTip(farmMoreBtn, "More options for the server list");
    }

    private async void RollBackSelected()
    {
        if (!CanChangeBinding()) return;

        if (_backups.CurrentRow?.DataBoundItem is not BindingBackupRecord backup)
        {
            Notify("Pick a saved change in the list first.", "Nothing selected");
            return;
        }

        if (backup.Restorable.StartsWith("Nothing to restore", StringComparison.Ordinal))
        {
            Notify(
                $"{PlainUndoState(backup.Restorable)}.\r\n\r\n" +
                $"Website: {backup.SiteName} (#{backup.SiteId})\r\n" +
                $"Web address: {backup.BindingInformation}\r\n" +
                $"What changed: {PlainBackupAction(backup.ActionDisplay)}\r\n\r\n" +
                "This record is kept as a history note. Click 'Check again' to see the current state.",
                "Nothing to undo");
            return;
        }

        var effect = backup.Action switch
        {
            BindingBackupActions.CreateBinding =>
                "This record was taken before the binding was added. Restoring removes that binding again.",
            BindingBackupActions.RemoveBinding =>
                "This record was taken before the binding was removed. Restoring adds the binding back and " +
                "attaches its certificate when the certificate is still in the store.",
            _ =>
                "This record was taken before a certificate was assigned. Restoring puts the previous certificate back."
        };

        var preview =
            "Put back one website change:\r\n\r\n" +
            $"Website: {backup.SiteName} (#{backup.SiteId})\r\n" +
            $"Web address: {backup.BindingInformation}\r\n" +
            $"What changed: {PlainBackupAction(backup.ActionDisplay)}\r\n" +
            $"Secure mode flags: {backup.SslFlags}\r\n\r\n" +
            $"Certificate before: {backup.PreviousCertificate}\r\n" +
            $"Windows entry before: {backup.MappingDisplay}\r\n" +
            $"Can undo: {PlainUndoState(backup.Restorable)}\r\n\r\n" +
            $"{effect}\r\n\r\n" +
            "No other website or setting is changed. Continue?";

        if (!Confirm("Put this change back", preview))
            return;

        _rollingBack = true;
        UpdateActionButtons();

        try
        {
            _status.Text = $"Restoring {backup.SiteName} {backup.BindingInformation}…";
            var report = await Task.Run(() => _rollback.Restore(backup));
            if (IsDisposed) return;

            MessageBox.Show(
                this,
                report.Summary + Environment.NewLine + Environment.NewLine + report.Describe(),
                report.Succeeded ? "Change put back" : "Change not fully put back",
                MessageBoxButtons.OK,
                report.Succeeded ? MessageBoxIcon.Information : MessageBoxIcon.Warning);

            _status.Text = "Put back: " + string.Join("; ", report.Steps.Select(s => $"{s.Target} {s.Status}")) +
                           ". Then click 'Check again' and 'Test websites now'.";

            var isBindingEdit = backup.Action is BindingBackupActions.CreateBinding or BindingBackupActions.RemoveBinding;
            ChangeJournalService.Record(
                isBindingEdit ? "Binding restore" : "Binding rollback",
                $"{backup.SiteName} ({backup.BindingInformation})",
                report.Summary,
                string.Join("; ", report.Steps.Select(s => $"{s.Target} {s.Status}")),
                report.Succeeded);

            RefreshData();
        }
        catch (Exception ex)
        {
            if (IsDisposed) return;
            MessageBox.Show(this, ex.Message, "Could not put the change back", MessageBoxButtons.OK, MessageBoxIcon.Error);
            _status.Text = "Could not put the change back.";
        }
        finally
        {
            _rollingBack = false;
            if (!IsDisposed) UpdateActionButtons();
        }
    }

    private async void PruneOldBackups()
    {
        if (!CanChangeBinding()) return;
        if (_settings.BackupRetentionDays <= 0)
        {
            Notify("MICRO keeps all saved changes because the keep-for setting is 0 days. Change it in Settings… to allow deleting old changes.", "Keep forever is on");
            return;
        }

        if (!Confirm("Delete very old saved changes",
                $"Delete saved changes older than {_settings.BackupRetentionDays} day(s), while keeping at least {_settings.BackupKeepMinPerTarget} newest change(s) for each website or file?"))
            return;

        _status.Text = "Deleting very old saved changes…";
        var res = await Task.Run(() => _backup.PruneOldBackups(_settings.BackupRetentionDays, _settings.BackupKeepMinPerTarget));
        if (IsDisposed) return;

        Notify($"Removed {res.RemovedRecords} old saved change(s) ({res.RemovedFiles} file(s), {res.FreedBytes / 1024.0:0.0} KB freed).", "Old changes deleted");
        RefreshData();
    }

    private async void RestoreCcsSnapshot()
    {
        if (!CanChangeCcs()) return;
        if (_ccsSnapshots.CurrentRow?.DataBoundItem is not CcsBackupRecord snapshot)
        {
            Notify("Pick a saved shared folder setting first.", "Nothing selected");
            return;
        }

        SecureString? sharePwd = null;
        SecureString? keyPwd = null;
        try
        {
            if (!string.Equals(snapshot.Availability, nameof(CcsAvailability.Disabled), StringComparison.OrdinalIgnoreCase))
            {
                if (snapshot.HasSharePassword)
                {
                    using var sp = new SecurePasswordDialog("CCS Share Password", $"Snapshot recorded a share password for '{snapshot.IdentityDisplay}'. Enter it (or cancel):");
                    if (sp.ShowDialog(this) != DialogResult.OK) return;
                    sharePwd = sp.Password;
                }
                if (snapshot.HasPrivateKeyPassword)
                {
                    using var kp = new SecurePasswordDialog("CCS Private-Key Password", "Snapshot recorded a private-key password. Enter it (or cancel):");
                    if (kp.ShowDialog(this) != DialogResult.OK) return;
                    keyPwd = kp.Password;
                }
            }

            if (!Confirm("Put the shared folder settings back",
                    $"Put back the shared folder settings from {snapshot.RecordName}?\n\n" +
                    $"Was the shared folder on: {PlainSnapshotState(snapshot.StateDisplay)}\nShared folder: {snapshot.StorePathDisplay}\nWindows user: {snapshot.IdentityDisplay}\n\n" +
                    "MICRO saves the current settings first."))
                return;

            var snapName = BackupService.ProposeCcsSnapshotFileName();
            _backup.CreateCcsSnapshot(_ccsLatest, $"before restoring snapshot {snapshot.RecordName}", snapName);
            await RunCcsTransitionAsync(
                "CCS snapshot restored",
                snapName,
                () => _ccsAdmin.RestoreSnapshot(snapshot, _ccsLatest.Enabled, sharePwd, keyPwd),
                "CCS settings restore",
                snapshot.RecordName);
        }
        finally
        {
            sharePwd?.Dispose();
            keyPwd?.Dispose();
        }
    }

    private async void RestoreCcsFileBackup()
    {
        if (!CanChangeCcs()) return;
        if (_ccsFileBackups.CurrentRow?.DataBoundItem is not CcsFileBackupRecord record)
        {
            Notify("Pick a saved shared folder file first.", "Nothing selected");
            return;
        }

        var what = record.NewFileName.Length > 0
            ? $"The rename to {record.NewFileName} is undone: {record.NewFileName} is removed and the earlier file is copied back."
            : record.PreviousBackupPath.Length > 0
                ? "The recorded previous file is copied back over the current one."
                : "The record has no earlier file, so the file created by that import is removed.";

        var preview =
            $"Put back one shared folder file:{Environment.NewLine}{Environment.NewLine}" +
            $"Shared folder: {record.StorePath}{Environment.NewLine}" +
            $"File: {record.FileName}{Environment.NewLine}" +
            $"Certificate before: {record.PreviousDisplay}{Environment.NewLine}" +
            $"Can undo: {PlainUndoState(record.Restorable)}{Environment.NewLine}{Environment.NewLine}" +
            what + $"{Environment.NewLine}{Environment.NewLine}Continue?";

        if (!Confirm("Put the shared folder file back", preview)) return;

        await RunGuardedWriteAsync(
            $"Restoring {record.FileName}…",
            () => FromCcs(_ccsFileService.Restore(record)),
            "The store file was not changed:",
            "Restore failed",
            "Store file restored",
            ["Run Verify TLS (SNI) to confirm what clients are served."],
            journal: new JournalRequest("CCS store file restore", record.FileName));
    }

    private void SaveFarmServers()
    {
        var updated = (_settings with { RemoteServers = _farmServersBox.Text.Trim() }).Normalized();
        var (ok, err) = _settingsService.Save(updated);
        if (!ok)
        {
            Refuse(err, "Could not save farm servers");
            return;
        }
        _settings = updated;
        Notify("Saved farm server list to settings.", "Web Farm Servers");
    }

    private async void RunFarmAudit()
    {
        if (_farmBusy) return;
        var servers = FarmInventoryService.ParseServerList(_farmServersBox.Text);
        if (servers.Count == 0)
            servers = [Environment.MachineName];

        _farmBusy = true;
        UpdateActionButtons();
        _farmState.Text = $"Checking {servers.Count} server(s): {string.Join(", ", servers)}…";

        try
        {
            var (rows, errors) = await _farmService.AuditServersAsync(servers, _settings.RenewalWindowDays);
            if (IsDisposed) return;

            _farmRows = rows;
            ApplyFarmFilter();

            var driftCount = rows.Count(r => r.Consistency.StartsWith("DRIFT", StringComparison.OrdinalIgnoreCase));
            var errNote = errors.Count > 0 ? $" {errors.Count} server(s) could not be read ({string.Join(" | ", errors)})." : "";
            _farmState.Text = $"Checked {servers.Count} server(s) and {rows.Count} website address(es). {driftCount} difference(s) between servers.{errNote}";
        }
        catch (Exception ex)
        {
            if (!IsDisposed)
                _farmState.Text = $"Could not check the servers: {ex.Message}";
        }
        finally
        {
            _farmBusy = false;
            if (!IsDisposed) UpdateActionButtons();
        }
    }

    private void ApplyFarmFilter()
    {
        var q = _farmFilter.Text;
        var filtered = _farmRows.Where(r =>
            GridHelper.MatchesAny(q, r.ServerName, r.SiteName, r.BindingInformation, r.HostName, r.SslMode, r.CertificateThumbprint,
                r.CertificateStatus, PlainCertificateStatus(r.CertificateStatus), r.CcsStatus, r.Consistency, PlainFarmConsistency(r.Consistency), r.DirectTlsStatus));
        GridHelper.Bind(_farmGrid, filtered);
        ApplyFarmColumns();
    }

    private async Task RunDirectFarmTlsProbeAsync()
    {
        if (_farmBusy) return;
        if (_farmRows.Count == 0)
        {
            Notify("Click 'Check servers now' first so MICRO knows which servers and hostnames to probe.", "No server list yet");
            return;
        }

        _farmBusy = true;
        UpdateActionButtons();
        _farmState.Text = "Probing TLS directly against every backend node IP (bypassing load balancer)…";
        try
        {
            var (checkedCount, mismatches, failures) = await _farmService.ProbeFarmNodesDirectlyAsync(_farmRows);
            if (IsDisposed) return;

            ApplyFarmFilter();
            _farmState.Text = $"Direct per-node TLS tested {checkedCount} endpoint(s): {mismatches} node mismatch/chain warning(s), {failures} unreachable.";
        }
        finally
        {
            _farmBusy = false;
            if (!IsDisposed) UpdateActionButtons();
        }
    }

    private void ExportFarmCsv()
    {
        if (_farmRows.Count == 0)
        {
            Notify("Click 'Check servers now' first, then save the list.", "No server data yet");
            return;
        }
        using var dlg = new SaveFileDialog
        {
            Title = "Save server certificate list",
            Filter = "CSV File (*.csv)|*.csv",
            FileName = $"IIS-WebFarm-SSL-{DateTime.Now:yyyyMMdd-HHmm}.csv"
        };
        if (dlg.ShowDialog(this) != DialogResult.OK) return;

        var lines = new List<string> { "Server,Site,Binding,HostName,SslMode,Thumbprint,Expires,CertStatus,CcsStatus,Consistency" };
        static string Csv(string v) => "\"" + (v ?? "").Replace("\"", "\"\"") + "\"";
        foreach (var r in _farmRows)
        {
            lines.Add(string.Join(",",
                Csv(r.ServerName), Csv(r.SiteName), Csv(r.BindingInformation), Csv(r.HostName),
                Csv(r.SslMode), Csv(r.CertificateThumbprint), Csv(r.CertificateExpiry),
                Csv(r.CertificateStatus), Csv(r.CcsStatus), Csv(r.Consistency)));
        }
        File.WriteAllLines(dlg.FileName, lines);
        Notify($"Exported web-farm inventory to:\n{dlg.FileName}", "Export complete");
    }

    private void ExportFarmPdf()
    {
        if (_farmRows.Count == 0)
        {
            Notify("Click 'Check servers now' first, then export the Farm PDF.", "No server data yet");
            return;
        }
        using var dlg = new SaveFileDialog
        {
            Title = "Save multi-server farm PDF compliance report",
            Filter = "PDF Compliance Report (*.pdf)|*.pdf",
            FileName = $"MicroIIS-Care-Farm-Report-{DateTime.Now:yyyyMMdd-HHmm}.pdf"
        };
        if (dlg.ShowDialog(this) != DialogResult.OK) return;

        PdfReportService.ExportFarmReport(dlg.FileName, BuildSnapshotInput(), _farmRows, _detailedFindings);
        Notify($"Exported farm compliance PDF to:\n{dlg.FileName}", "Farm PDF exported");
    }

    private void FixFarmDrift()
    {
        if (_farmBusy) return;
        if (!IsAdministrator())
        {
            Notify("Please run MicroIIS-Care as Administrator before updating farm certificates.", "Administrator required");
            return;
        }

        var plan = FarmInventoryService.BuildDriftRemediationPlan(_farmRows);
        if (plan.Count == 0)
        {
            Notify("No certificate drift detected across the checked servers. Click 'Check servers now' after adding servers.", "No drift found");
            return;
        }

        var servers = FarmInventoryService.ParseServerList(_farmServersBox.Text);
        if (servers.Count == 0)
            servers = [Environment.MachineName];

        using var dlg = new FarmDriftDialog(_farmService, plan, servers, _iis, _backup, _ccsLatest);
        if (dlg.ShowDialog(this) == DialogResult.OK || dlg.Changed)
            RunFarmAudit();
    }

}
