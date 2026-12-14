using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;

namespace MicronIISSSLManager.UI;

/// <summary>
/// Lists the recorded web.config backups for one site and puts one back. The backup copy is
/// hashed before the write and the target is hashed again after it. The action is journalled.
/// </summary>
public sealed class WebConfigRestoreDialog : Form
{
    private readonly HttpsPolicyService _service = new();
    private readonly string _siteName;
    private readonly string _webConfigPath;
    private readonly string _backupFolder;
    private readonly bool _isAdministrator;
    private readonly Action<string, string, string, bool, string> _journal;
    private readonly Label _state = new();
    private readonly DataGridView _grid = new();
    private readonly Button _restore = new() { Text = "Restore selected…" };
    private IReadOnlyList<WebConfigBackupRecord> _records = Array.Empty<WebConfigBackupRecord>();

    /// <summary>True when a file was put back in this session.</summary>
    public bool Restored { get; private set; }

    public WebConfigRestoreDialog(
        string siteName,
        string webConfigPath,
        string backupFolder,
        bool isAdministrator,
        Action<string, string, string, bool, string> journal)
    {
        _siteName = siteName;
        _webConfigPath = webConfigPath;
        _backupFolder = backupFolder;
        _isAdministrator = isAdministrator;
        _journal = journal;

        Text = $"Restore web.config — {siteName}";
        GridHelper.ApplyAppIcon(this);
        Width = 980;
        Height = 520;
        MinimumSize = new Size(700, 380);
        StartPosition = FormStartPosition.CenterParent;

        var banner = GridHelper.CreateBanner(_state, shaded: true);
        GridHelper.Configure(_grid);
        GridHelper.AttachRowTone<WebConfigBackupRecord>(_grid, r => r.ReadBackOk ? RowTone.Good : RowTone.Bad);
        _restore.Enabled = isAdministrator;
        _restore.Click += (_, _) => RestoreSelected();
        _grid.CellDoubleClick += (_, e) =>
        {
            if (e.RowIndex >= 0)
                RestoreSelected();
        };

        var close = new Button { Text = "Close", DialogResult = DialogResult.Cancel };
        var bottom = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, close, _restore);

        Controls.Add(_grid);
        Controls.Add(banner);
        Controls.Add(bottom);
        CancelButton = close;

        RefreshList();
    }

    private void RefreshList()
    {
        _records = _service.GetBackups(_backupFolder, _webConfigPath, out var warnings);
        GridHelper.Bind(_grid, _records);

        var warningText = warnings.Count == 0 ? "" : " " + string.Join(" ", warnings);
        _state.Text = _records.Count == 0
            ? $"No recorded backup for {_webConfigPath} in {_backupFolder}.{warningText}"
            : $"{_records.Count} backup(s) for {_webConfigPath}. A record with an unchecked backup check cannot be restored safely. " +
              $"The file is read back and hashed after the restore.{warningText}";

        _restore.Enabled = _isAdministrator && _records.Count > 0;
    }

    private void RestoreSelected()
    {
        if (!_isAdministrator)
        {
            MessageBox.Show(this, "Relaunch MICRON as administrator to write web.config.",
                "Administrator rights needed", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        if (_grid.CurrentRow?.DataBoundItem is not WebConfigBackupRecord record)
        {
            MessageBox.Show(this, "Select a backup row first.", "Nothing selected",
                MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        var what = record.PreviouslyExisted
            ? $"Put back the file saved on {record.CreatedLocal:yyyy-MM-dd HH:mm}?"
            : "The file did not exist before that change. Restoring removes web.config from this site.";

        if (MessageBox.Show(this, $"{what}\n\n{record.WebConfigPath}", "Restore web.config",
                MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
            return;

        var result = _service.Restore(record);

        _journal(
            "web.config restore",
            _siteName,
            result.Ok ? result.Detail : result.Error,
            result.Ok,
            result.Ok ? "The restored file was read back and its SHA-256 matched the backup." : "Not restored.");

        if (!result.Ok)
        {
            MessageBox.Show(this, result.Error, "web.config not restored", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return;
        }

        Restored = true;
        MessageBox.Show(this, result.Detail, "web.config restored", MessageBoxButtons.OK, MessageBoxIcon.Information);
        RefreshList();
    }
}
