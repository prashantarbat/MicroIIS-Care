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
    private readonly Button _pruneBackups = new();
    private readonly Button _openBackupFolder = new();
    private readonly Button _restoreCcsSnapshot = new();
    private readonly Button _restoreCcsFile = new();
    private readonly Button _auditFarm = new();
    private readonly Button _exportFarmCsv = new();

    private void BuildBackupsTab()
    {
        _backupTab.Padding = new Padding(4);
        _backupLabel.Text = $"Backups folder: {_backup.BackupFolder}";
        _restore.Text = "Restore selected binding"; _restore.Click += (_, _) => RollBackSelected();
        _pruneBackups.Text = "Prune old backups…"; _pruneBackups.Click += (_, _) => PruneOldBackups();
        _openBackupFolder.Text = "Open folder"; _openBackupFolder.Click += (_, _) => OpenFolderInExplorer(_backup.BackupFolder, "Backup folder");
        var backupBar = GridHelper.CreateCaptionActionBar(_backupLabel, DockStyle.Top, shaded: true, _restore, _pruneBackups, _openBackupFolder);

        GridHelper.Configure(_backups);
        GridHelper.Configure(_ccsSnapshots);
        GridHelper.Configure(_ccsFileBackups);
        GridHelper.AttachRowTone<BindingBackupRecord>(_backups, b => b.Restorable.StartsWith("Ready", StringComparison.Ordinal) ? RowTone.Good : RowTone.Warn);
        GridHelper.AttachRowTone<CcsFileBackupRecord>(_ccsFileBackups, b => b.Restorable.StartsWith("Ready", StringComparison.Ordinal) ? RowTone.Good : RowTone.Bad);

        var ccsSnapCaption = new Label { Text = "CCS configuration snapshots: saved before enable, reconfigure, disable, or clear" };
        _restoreCcsSnapshot.Text = "Restore CCS settings…"; _restoreCcsSnapshot.Click += (_, _) => RestoreCcsSnapshot();
        var ccsSnapBar = GridHelper.CreateCaptionActionBar(ccsSnapCaption, DockStyle.Fill, shaded: false, _restoreCcsSnapshot);

        var ccsFileCaption = new Label { Text = "CCS store file backups: imports, rotations, renames, and orphan removals (restorable)" };
        _restoreCcsFile.Text = "Restore selected store file"; _restoreCcsFile.Click += (_, _) => RestoreCcsFileBackup();
        var ccsFileBar = GridHelper.CreateCaptionActionBar(ccsFileCaption, DockStyle.Fill, shaded: false, _restoreCcsFile);

        var backupLayout = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 1, RowCount = 6 };
        backupLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        backupLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 36));
        backupLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        backupLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 28));
        backupLayout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        backupLayout.RowStyles.Add(new RowStyle(SizeType.Percent, 36));
        backupLayout.Controls.Add(new Label { AutoSize = true, Anchor = AnchorStyles.Left, Margin = new Padding(8, 4, 8, 4), Text = "Binding assignment backups: one binding each, restorable" }, 0, 0);
        backupLayout.Controls.Add(_backups, 0, 1);
        backupLayout.Controls.Add(ccsSnapBar, 0, 2);
        backupLayout.Controls.Add(_ccsSnapshots, 0, 3);
        backupLayout.Controls.Add(ccsFileBar, 0, 4);
        backupLayout.Controls.Add(_ccsFileBackups, 0, 5);
        _backupTab.Controls.Add(backupLayout);
        _backupTab.Controls.Add(backupBar);
    }

    private void BuildFarmTab()
    {
        _farmTab.Padding = new Padding(4);
        _farmState.Text = "Enter comma-separated server names (local machine audited without WinRM; remote hosts via WinRM PowerShell) and click Audit Farm.";
        var farmBanner = GridHelper.CreateBanner(_farmState);
        _farmServersBox.Text = string.IsNullOrWhiteSpace(_settings.RemoteServers) ? Environment.MachineName : _settings.RemoteServers;
        _auditFarm.Text = "Audit Farm"; _auditFarm.Click += (_, _) => RunFarmAudit();
        _exportFarmCsv.Text = "Export Farm CSV…"; _exportFarmCsv.Click += (_, _) => ExportFarmCsv();
        var farmSaveBtn = new Button { Text = "Save servers" }; farmSaveBtn.Click += (_, _) => SaveFarmServers();
        var farmServerBar = GridHelper.CreateActionFlowBar(
            DockStyle.Top,
            FlowDirection.LeftToRight,
            new Label { Text = "Farm servers:", AutoSize = true, Margin = new Padding(0, 8, 6, 0) },
            _farmServersBox,
            _auditFarm,
            farmSaveBtn,
            _exportFarmCsv);
        var farmFilterBar = GridHelper.CreateFilterBar("Filter web-farm inventory by server, site, host, thumbprint, status, or drift…", out _farmFilter);
        _farmFilter.TextChanged += (_, _) => ApplyFarmFilter();
        GridHelper.Configure(_farmGrid);
        GridHelper.AttachRowTone<FarmBindingRow>(_farmGrid, r =>
            r.Consistency.StartsWith("DRIFT", StringComparison.OrdinalIgnoreCase) ||
            r.CertificateStatus.Contains("Expired", StringComparison.OrdinalIgnoreCase) ||
            r.CertificateStatus.StartsWith("Query failed", StringComparison.OrdinalIgnoreCase)
                ? RowTone.Bad
                : r.Consistency.StartsWith("Present on", StringComparison.OrdinalIgnoreCase) ||
                  r.CertificateStatus.Contains("Expires within", StringComparison.OrdinalIgnoreCase)
                    ? RowTone.Warn
                    : RowTone.Good);
        _farmTab.Controls.Add(_farmGrid);
        _farmTab.Controls.Add(farmFilterBar);
        _farmTab.Controls.Add(farmServerBar);
        _farmTab.Controls.Add(farmBanner);
    }

    private async void RollBackSelected()
    {
        if (!CanChangeBinding()) return;

        if (_backups.CurrentRow?.DataBoundItem is not BindingBackupRecord backup)
        {
            Notify("Select a binding backup record first.", "Nothing selected");
            return;
        }

        var preview =
            "Roll back one binding only:\r\n\r\n" +
            $"Website: {backup.SiteName} (#{backup.SiteId})\r\n" +
            $"Binding: {backup.BindingInformation}\r\n" +
            $"SSL flags recorded: {backup.SslFlags}\r\n\r\n" +
            $"Previous certificate: {backup.PreviousCertificate}\r\n" +
            $"HTTP.sys mapping: {backup.MappingDisplay}\r\n" +
            $"Backup health: {backup.Restorable}\r\n\r\n" +
            "No other site, binding, or applicationHost.config section is changed. Continue?";

        if (!Confirm("Roll back this binding", preview))
            return;

        _rollingBack = true;
        UpdateActionButtons();

        try
        {
            _status.Text = $"Rolling back {backup.SiteName} {backup.BindingInformation}…";
            var report = await Task.Run(() => _rollback.Restore(backup));
            if (IsDisposed) return;

            MessageBox.Show(
                this,
                report.Summary + Environment.NewLine + Environment.NewLine + report.Describe(),
                report.Succeeded ? "Rollback complete" : "Rollback incomplete",
                MessageBoxButtons.OK,
                report.Succeeded ? MessageBoxIcon.Information : MessageBoxIcon.Warning);

            _status.Text = "Rollback: " + string.Join("; ", report.Steps.Select(s => $"{s.Target} {s.Status}")) +
                           ". Verify with Refresh IIS and Verify TLS (SNI).";

            ChangeJournalService.Record(
                "Binding rollback",
                $"{backup.SiteName} ({backup.BindingInformation})",
                report.Summary,
                string.Join("; ", report.Steps.Select(s => $"{s.Target} {s.Status}")),
                report.Succeeded);

            RefreshData();
        }
        catch (Exception ex)
        {
            if (IsDisposed) return;
            MessageBox.Show(this, ex.Message, "Rollback failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
            _status.Text = "Rollback failed.";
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
            Notify("Backup retention is set to 0 (keep forever). Change it in Settings… to enable pruning.", "Retention disabled");
            return;
        }

        if (!Confirm("Prune old backups",
                $"Delete backup records older than {_settings.BackupRetentionDays} day(s) while keeping at least {_settings.BackupKeepMinPerTarget} newest record(s) per binding/file?"))
            return;

        _status.Text = "Pruning old backup records…";
        var res = await Task.Run(() => _backup.PruneOldBackups(_settings.BackupRetentionDays, _settings.BackupKeepMinPerTarget));
        if (IsDisposed) return;

        Notify($"Removed {res.RemovedRecords} old backup record(s) ({res.RemovedFiles} file(s), {res.FreedBytes / 1024.0:0.0} KB freed).", "Prune complete");
        RefreshData();
    }

    private async void RestoreCcsSnapshot()
    {
        if (!CanChangeCcs()) return;
        if (_ccsSnapshots.CurrentRow?.DataBoundItem is not CcsBackupRecord snapshot)
        {
            Notify("Select a CCS configuration snapshot first.", "Nothing selected");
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

            if (!Confirm("Restore CCS configuration snapshot",
                    $"Restore CCS configuration from {snapshot.RecordName}?\n\n" +
                    $"Recorded state: {snapshot.StateDisplay}\nStore path: {snapshot.StorePathDisplay}\nIdentity: {snapshot.IdentityDisplay}\n\n" +
                    "A new snapshot of the current CCS configuration will be saved first."))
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
            Notify("Select a CCS store file backup first.", "Nothing selected");
            return;
        }

        var what = record.NewFileName.Length > 0
            ? $"The rename to {record.NewFileName} is undone: {record.NewFileName} is removed and the earlier file is copied back."
            : record.PreviousBackupPath.Length > 0
                ? "The recorded previous file is copied back over the current one."
                : "The record has no earlier file, so the file created by that import is removed.";

        var preview =
            $"Restore one store file:{Environment.NewLine}{Environment.NewLine}" +
            $"Store folder: {record.StorePath}{Environment.NewLine}" +
            $"File: {record.FileName}{Environment.NewLine}" +
            $"Previous certificate: {record.PreviousDisplay}{Environment.NewLine}" +
            $"Health: {record.Restorable}{Environment.NewLine}{Environment.NewLine}" +
            what + $"{Environment.NewLine}{Environment.NewLine}Continue?";

        if (!Confirm("Restore the CCS store file", preview)) return;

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
        _farmState.Text = $"Auditing {servers.Count} server(s): {string.Join(", ", servers)}…";

        try
        {
            var (rows, errors) = await _farmService.AuditServersAsync(servers, _settings.RenewalWindowDays);
            if (IsDisposed) return;

            _farmRows = rows;
            ApplyFarmFilter();

            var driftCount = rows.Count(r => r.Consistency.StartsWith("DRIFT", StringComparison.OrdinalIgnoreCase));
            var errNote = errors.Count > 0 ? $" Errors: {errors.Count} server(s) failed ({string.Join(" | ", errors)})." : "";
            _farmState.Text = $"Audited {servers.Count} server(s), {rows.Count} binding row(s), {driftCount} farm drift item(s).{errNote}";
        }
        catch (Exception ex)
        {
            if (!IsDisposed)
                _farmState.Text = $"Farm audit failed: {ex.Message}";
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
            GridHelper.MatchesAny(q, r.ServerName, r.SiteName, r.BindingInformation, r.HostName, r.SslMode, r.CertificateThumbprint, r.CertificateStatus, r.CcsStatus, r.Consistency));
        GridHelper.Bind(_farmGrid, filtered);
    }

    private void ExportFarmCsv()
    {
        if (_farmRows.Count == 0)
        {
            Notify("Run Audit Farm first before exporting.", "No farm data");
            return;
        }
        using var dlg = new SaveFileDialog
        {
            Title = "Export Web-Farm SSL Inventory CSV",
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

}
