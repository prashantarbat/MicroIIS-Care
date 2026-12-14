using System.Text;
using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;

namespace MicronIISSSLManager.UI;

/// <summary>
/// Saves the current bindings, TLS flags, HTTP.sys mappings and CCS settings as a baseline, then
/// lists every difference from it. It only reads: saving a baseline changes nothing on the server.
/// </summary>
public sealed class BaselineDriftDialog : Form
{
    private readonly BaselineService _service;
    private readonly Func<BaselineCurrentState> _current;
    private readonly Label _state = new();
    private readonly DataGridView _grid = new();
    private readonly Button _save = new() { Text = "Save current as baseline…" };
    private readonly Button _compare = new() { Text = "Compare now" };
    private readonly Button _export = new() { Text = "Export drift CSV…" };
    private BaselineDriftReport? _report;

    public BaselineDriftDialog(Func<BaselineCurrentState> current, BaselineService? service = null)
    {
        _current = current;
        _service = service ?? new BaselineService();

        Text = "Baseline & Drift";
        GridHelper.ApplyAppIcon(this);
        Width = 1120;
        Height = 620;
        MinimumSize = new Size(760, 420);
        StartPosition = FormStartPosition.CenterParent;

        var banner = GridHelper.CreateBanner(_state, shaded: true);
        GridHelper.Configure(_grid);
        GridHelper.AttachRowTone<BaselineDriftRow>(_grid, row =>
            row.Change == "Removed" ? RowTone.Bad
            : row.Change == "Changed" ? RowTone.Warn
            : RowTone.Normal);

        var close = new Button { Text = "Close", DialogResult = DialogResult.Cancel };
        _save.Click += (_, _) => SaveBaseline();
        _compare.Click += (_, _) => RefreshReport();
        _export.Click += (_, _) => ExportCsv();
        var bottom = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, close, _export, _compare, _save);

        Controls.Add(_grid);
        Controls.Add(banner);
        Controls.Add(bottom);
        CancelButton = close;

        RefreshReport();
    }

    private void RefreshReport()
    {
        var (baseline, error) = _service.Load();
        if (error.Length > 0)
        {
            _report = null;
            GridHelper.Bind(_grid, Array.Empty<BaselineDriftRow>());
            _state.Text = error;
            _export.Enabled = false;
            return;
        }

        if (baseline is null)
        {
            _report = null;
            GridHelper.Bind(_grid, Array.Empty<BaselineDriftRow>());
            _state.Text = $"No baseline saved yet. Save the current state to {_service.FilePath}, then compare after a change. " +
                          "A baseline holds bindings, TLS flags, certificates, HTTP.sys mappings and CCS settings. It never holds a password.";
            _export.Enabled = false;
            return;
        }

        var current = _current();
        _report = _service.Compare(baseline, current.Bindings, current.HttpBindings, current.Mappings, current.Ccs);
        GridHelper.Bind(_grid, _report.Rows);
        _state.Text = $"{_report.Summary} Baseline file: {_service.FilePath}";
        _export.Enabled = _report.HasDrift;
    }

    private void SaveBaseline()
    {
        var current = _current();
        if (!current.Bindings.Any() && !current.HttpBindings.Any() && current.Ccs.Availability == CcsAvailability.IisUnavailable)
        {
            MessageBox.Show(this,
                "There is no discovery data to save. Refresh IIS while IIS is reachable, then open this page again.",
                "Nothing to save", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        var exists = _service.Exists;
        var question = exists
            ? $"Replace the saved baseline at {_service.FilePath} with the current state?"
            : $"Save the current state as the baseline at {_service.FilePath}?";

        if (MessageBox.Show(this, question + "\n\n" +
                $"{current.Bindings.Count} HTTPS binding(s), {current.HttpBindings.Count} plain HTTP binding(s), " +
                $"{current.Mappings.Count} HTTP.sys mapping(s), CCS {current.Ccs.Availability}.",
                "Save baseline", MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
            return;

        var snapshot = _service.Capture(current.Bindings, current.HttpBindings, current.Mappings, current.Ccs);
        var (ok, error) = _service.Save(snapshot);
        if (!ok)
        {
            MessageBox.Show(this, error, "Baseline not saved", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return;
        }

        RefreshReport();
        MessageBox.Show(this, $"Baseline saved to:\n{_service.FilePath}", "Baseline saved",
            MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    private void ExportCsv()
    {
        if (_report is null || !_report.HasDrift) return;

        using var dialog = new SaveFileDialog
        {
            Title = "Export drift report",
            Filter = "CSV drift report (*.csv)|*.csv",
            FileName = $"IIS-SSL-Drift-{Environment.MachineName}-{DateTime.Now:yyyyMMdd-HHmm}"
        };

        if (dialog.ShowDialog(this) != DialogResult.OK) return;

        try
        {
            var csv = new StringBuilder();
            csv.AppendLine("Category,Target,Change,Baseline,Now");
            foreach (var row in _report.Rows)
                csv.AppendLine(string.Join(",", Escape(row.Category), Escape(row.Target), Escape(row.Change), Escape(row.Before), Escape(row.After)));

            File.WriteAllText(dialog.FileName, csv.ToString());
            MessageBox.Show(this, $"Exported {_report.Rows.Count} drift item(s) to:\n{dialog.FileName}",
                "Drift exported", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            MessageBox.Show(this, ex.Message, "Export failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private static string Escape(string value) =>
        value.Contains(',', StringComparison.Ordinal) || value.Contains('"', StringComparison.Ordinal)
            ? "\"" + value.Replace("\"", "\"\"", StringComparison.Ordinal) + "\""
            : value;
}
