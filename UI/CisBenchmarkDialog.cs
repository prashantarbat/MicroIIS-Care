using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;

namespace MicronIISSSLManager.UI;

/// <summary>
/// Shows the CIS IIS 10 hardening checklist. Mark a control to apply it; the IIS controls are
/// written from one commit after a configuration backup. Manual rows and rows handled by another
/// workflow stay read-only and say where to act.
/// </summary>
public sealed class CisBenchmarkDialog : Form
{
    private readonly CisIisBenchmarkService _service = new();
    private readonly bool _isAdministrator;
    private readonly string _backupFolder;
    private readonly Action<string, string, string, bool, string> _journal;
    private readonly DataGridView _grid = new();
    private readonly Label _state = new();
    private readonly Label _guidance = new() { AutoSize = true, MaximumSize = new Size(1080, 0) };
    private readonly Button _apply = new() { Text = "Apply selected changes…" };
    private readonly Button _selectNonCompliant = new() { Text = "Select all that need fixing" };
    private readonly Button _exportCsv = new() { Text = "Save list as CSV…" };
    private readonly Button _refresh = new() { Text = "Check again" };
    private readonly CheckBox _nonCompliantOnly = new() { Text = "Only show items that need fixing", AutoSize = true };
    private TextBox _filter = null!;
    private IReadOnlyList<CisBenchmarkItem> _items = Array.Empty<CisBenchmarkItem>();

    /// <summary>True when at least one control was applied in this session.</summary>
    public bool Applied { get; private set; }

    public CisBenchmarkDialog(
        bool isAdministrator,
        string backupFolder,
        Action<string, string, string, bool, string> journal)
    {
        _isAdministrator = isAdministrator;
        _backupFolder = backupFolder;
        _journal = journal;

        Text = "IIS security checklist (CIS)";
        GridHelper.ApplyAppIcon(this);
        Width = 1180;
        Height = 700;
        MinimumSize = new Size(860, 480);
        StartPosition = FormStartPosition.CenterParent;

        var banner = GridHelper.CreateBanner(_state, shaded: true);
        var filterBar = GridHelper.CreateFilterBar(
            "Search by control number, name, current value, wanted value or result…", out _filter, _nonCompliantOnly);
        _filter.TextChanged += (_, _) => ApplyFilter();
        _nonCompliantOnly.CheckedChanged += (_, _) => ApplyFilter();

        GridHelper.Configure(_grid);
        _grid.ReadOnly = false;
        _grid.EditMode = DataGridViewEditMode.EditOnEnter;
        _grid.CurrentCellDirtyStateChanged += (_, _) =>
        {
            if (_grid.IsCurrentCellDirty)
                _grid.CommitEdit(DataGridViewDataErrorContexts.Commit);
        };
        _grid.CellBeginEdit += (_, e) =>
        {
            if (e.RowIndex < 0 || e.RowIndex >= _grid.Rows.Count)
                return;
            if (_grid.Rows[e.RowIndex].DataBoundItem is CisBenchmarkItem item && !item.CanApply)
                e.Cancel = true;
        };
        _grid.CellValueChanged += (_, _) => UpdateState();
        _grid.SelectionChanged += (_, _) => ShowGuidance();
        GridHelper.AttachRowTone<CisBenchmarkItem>(_grid, item =>
            item.Status == CisIisBenchmarkService.Compliant ? RowTone.Good
            : item.Status == CisIisBenchmarkService.NotCompliant ? RowTone.Warn
            : item.Status == CisIisBenchmarkService.Unreadable ? RowTone.Bad
            : RowTone.Normal);

        _apply.Click += (_, _) => ApplySelected();
        _selectNonCompliant.Click += (_, _) => SelectAllNonCompliant();
        _exportCsv.Click += (_, _) => ExportChecklistCsv();
        _refresh.Click += (_, _) => LoadChecklist();
        var close = new Button { Text = "Close", DialogResult = DialogResult.Cancel };
        var bottom = GridHelper.CreateActionFlowBar(
            DockStyle.Bottom,
            FlowDirection.RightToLeft,
            close,
            _apply,
            _selectNonCompliant,
            _exportCsv,
            _refresh);
        GridHelper.StylePrimaryButton(_apply, minWidth: 135);
        GridHelper.StyleButton(_selectNonCompliant, minWidth: 145);
        GridHelper.StyleButton(_exportCsv, minWidth: 115);

        var guidancePanel = new TableLayoutPanel
        {
            Dock = DockStyle.Bottom,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1,
            RowCount = 1,
            Padding = new Padding(8, 4, 8, 4),
            BackColor = Color.White
        };
        guidancePanel.Controls.Add(_guidance, 0, 0);

        Controls.Add(_grid);
        Controls.Add(filterBar);
        Controls.Add(guidancePanel);
        Controls.Add(bottom);
        Controls.Add(banner);
        CancelButton = close;

        LoadChecklist();
    }

    private void LoadChecklist()
    {
        _items = _service.Inspect();
        ApplyFilter();
    }

    private void ApplyFilter()
    {
        var query = _filter.Text;
        var rows = _items
            .Where(item =>
                (!_nonCompliantOnly.Checked || item.Status == CisIisBenchmarkService.NotCompliant) &&
                GridHelper.MatchesAny(query, item.Id, item.Level, item.Control, item.Current, item.Target, item.Status))
            .ToList();

        GridHelper.Bind(_grid, rows);
        _grid.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.None;
        foreach (DataGridViewColumn column in _grid.Columns)
        {
            column.ReadOnly = column.DataPropertyName != nameof(CisBenchmarkItem.Selected);
            column.AutoSizeMode = column.DataPropertyName == nameof(CisBenchmarkItem.Control)
                ? DataGridViewAutoSizeColumnMode.Fill
                : DataGridViewAutoSizeColumnMode.DisplayedCells;
        }

        var focused = _grid.Rows.Count > 0 ? _grid.Rows[0] : null;
        if (focused is not null)
            _grid.CurrentCell = focused.Cells[nameof(CisBenchmarkItem.Control)];

        UpdateState();
        ShowGuidance();
    }

    private void ShowGuidance()
    {
        var item = _grid.CurrentRow?.DataBoundItem as CisBenchmarkItem;
        _guidance.Text = item is null
            ? "Pick a row to read what this control does and what to do."
            : $"{item.Id} {item.Control}: {item.Guidance}";
    }

    private void UpdateState()
    {
        var compliant = _items.Count(item => item.Status == CisIisBenchmarkService.Compliant);
        var notCompliant = _items.Count(item => item.Status == CisIisBenchmarkService.NotCompliant);
        var actionableNonCompliant = _items.Count(item => item.CanApply && item.Status == CisIisBenchmarkService.NotCompliant);
        var selected = _items.Count(item => item.Selected && item.CanApply);
        var unreadable = _items.Count(item => item.Status == CisIisBenchmarkService.Unreadable);
        var evaluated = compliant + notCompliant;
        var scorePct = evaluated > 0 ? (int)Math.Round(100.0 * compliant / evaluated) : 0;

        _state.Text =
            $"Checked {evaluated} controls: {compliant} match the checklist ({scorePct}%). " +
            $"{notCompliant} need fixing. {selected} selected to change. " +
            "MICRON saves a backup copy of the IIS settings first, then changes all selected items together and reads them again." +
            (unreadable > 0 ? $" {unreadable} row(s) could not be read. Start MICRON as administrator after IIS is installed." : "") +
            (_isAdministrator ? "" : " You need administrator rights to change these settings.");

        _selectNonCompliant.Enabled = actionableNonCompliant > 0;
        _exportCsv.Enabled = _items.Count > 0;
        _apply.Enabled = _isAdministrator && selected > 0;
    }

    private void SelectAllNonCompliant()
    {
        foreach (var item in _items)
        {
            if (item.CanApply && item.Status == CisIisBenchmarkService.NotCompliant)
                item.Selected = true;
        }
        _grid.Refresh();
        UpdateState();
    }

    private void ExportChecklistCsv()
    {
        using var sfd = new SaveFileDialog
        {
            Filter = "CSV file (*.csv)|*.csv",
            FileName = $"CIS-IIS10-Checklist-{Environment.MachineName}-{DateTime.Now:yyyyMMdd}.csv"
        };
        if (sfd.ShowDialog(this) != DialogResult.OK)
            return;

        try
        {
            ReportExportService.ExportCisChecklistCsv(sfd.FileName, _items);
            MessageBox.Show(this, $"The checklist was saved to {sfd.FileName}", "Checklist saved",
                MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            MessageBox.Show(this, "The list could not be saved. " + ex.Message, "Save failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private async void ApplySelected()
    {
        if (!_isAdministrator)
        {
            MessageBox.Show(this, "You need administrator rights to change IIS settings. Close MICRON, then start it again as administrator.",
                "Administrator rights needed", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        var selected = _items.Where(item => item.Selected && item.CanApply).ToList();
        if (selected.Count == 0)
        {
            MessageBox.Show(this, "Check at least one item first.",
                "Nothing checked", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        var list = string.Join(Environment.NewLine, selected.Select(item => $"  {item.Id}  {item.Control}  ->  {item.Target}"));
        var warning = selected.Any(item => item.Id == "4.7")
            ? Environment.NewLine + Environment.NewLine +
              "Item 4.7 only allows file types on the list. It can block downloads and other file types. Check your website after the change."
            : "";

        if (MessageBox.Show(
                this,
                $"Change these IIS settings for this whole server?{Environment.NewLine}{Environment.NewLine}{list}{warning}" +
                $"{Environment.NewLine}{Environment.NewLine}" +
                "MICRON saves a backup copy of the IIS settings first. After the change, it reads IIS again to check the result.",
                "Apply checklist changes",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button2) != DialogResult.Yes)
        {
            return;
        }

        _apply.Enabled = false;
        _refresh.Enabled = false;

        var target = string.Join(", ", selected.Select(item => item.Id));

        try
        {
            var result = await Task.Run(() => _service.Apply(_items, _backupFolder));
            if (IsDisposed)
                return;

            _journal(
                "CIS IIS 10 hardening",
                target,
                result.Ok ? result.Detail : result.Error,
                result.Ok,
                result.Ok ? "MICRON read IIS again after the change."
                    : result.BackupPath.Length > 0 ? "Not confirmed. Check the current state in the message." : "Not changed.");

            if (!result.Ok)
            {
                MessageBox.Show(this, result.Error, "Settings were not changed",
                    MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            Applied = true;
            MessageBox.Show(this, result.Detail, "Checklist changes applied",
                MessageBoxButtons.OK, MessageBoxIcon.Information);
            LoadChecklist();
        }
        catch (Exception ex)
        {
            if (IsDisposed)
                return;

            // The change may already be on disk when the journal or a read fails.
            _journal("CIS IIS 10 hardening", target, ex.Message, false, "Not confirmed.");
            MessageBox.Show(this, "MICRON could not confirm the change. " + ex.Message, "Change not confirmed",
                MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
        finally
        {
            if (!IsDisposed)
            {
                _refresh.Enabled = true;
                UpdateState();
            }
        }
    }
}
