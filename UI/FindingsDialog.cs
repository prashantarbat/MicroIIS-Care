using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.UI;

/// <summary>
/// Interactive filterable Findings explorer allowing operators to double-click any conflict,
/// wrong-domain certificate, HTTP.sys drift, or CCS error to jump or launch its remediation flow.
/// </summary>
public sealed class FindingsDialog : Form
{
    private readonly IReadOnlyList<HealthFinding> _all;
    private readonly DataGridView _grid = new();
    private readonly TextBox _filter;
    private readonly Button _jumpButton = new() { Text = "Jump to row" };
    private readonly Button _fixButton = new() { Text = "Fix this problem…" };
    private readonly ComboBox _severityFilter = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 130 };
    private readonly ComboBox _categoryFilter = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 210 };
    private readonly CheckBox _showSuppressed = new() { Text = "Show accepted risks", AutoSize = true };
    private readonly Button _suppressButton = new() { Text = "Accept risk…" };
    private readonly Action<HealthFinding, bool> _onExecuteFinding;
    private readonly Action<HealthFinding, string, DateTime>? _onSuppress;
    private readonly Action<HealthFinding>? _onUnsuppress;

    public FindingsDialog(
        IReadOnlyList<HealthFinding> findings,
        int bindingCount,
        int mappingCount,
        Action<HealthFinding, bool> onExecuteFinding,
        Action<HealthFinding, string, DateTime>? onSuppress = null,
        Action<HealthFinding>? onUnsuppress = null)
    {
        _all = findings;
        _onExecuteFinding = onExecuteFinding;
        _onSuppress = onSuppress;
        _onUnsuppress = onUnsuppress;

        Text = $"Problems found ({findings.Count})";
        GridHelper.ApplyAppIcon(this);
        Width = 1080;
        Height = 620;
        MinimumSize = new Size(760, 420);
        StartPosition = FormStartPosition.CenterParent;

        var summary = new Label
        {
            Text = BuildSummary(findings, bindingCount)
        };
        var banner = GridHelper.CreateBanner(summary, shaded: true);

        var filterBar = GridHelper.CreateFilterBar("Search problems by level, type, website, web address or message…", out _filter, _severityFilter, _categoryFilter, _showSuppressed);
        _filter.TextChanged += (_, _) => ApplyFilter();
        _showSuppressed.CheckedChanged += (_, _) => ApplyFilter();
        _showSuppressed.Visible = onSuppress is not null || findings.Any(f => f.SuppressionText.Length > 0);
        _severityFilter.Items.AddRange(["All severities", "Critical", "Warning", "Info"]);
        _severityFilter.SelectedIndex = 0;
        _categoryFilter.Items.Add("All categories");
        foreach (var category in findings
                     .Select(f => f.Category)
                     .Where(c => c.Length > 0)
                     .Distinct(StringComparer.OrdinalIgnoreCase)
                     .OrderBy(c => c, StringComparer.OrdinalIgnoreCase))
            _categoryFilter.Items.Add(category);
        _categoryFilter.SelectedIndex = 0;
        _severityFilter.SelectedIndexChanged += (_, _) => ApplyFilter();
        _categoryFilter.SelectedIndexChanged += (_, _) => ApplyFilter();

        GridHelper.Configure(_grid);
        GridHelper.AttachRowTone<HealthFinding>(_grid, f =>
            f.Severity.Equals("Critical", StringComparison.OrdinalIgnoreCase) ? RowTone.Bad
            : f.Severity.Equals("Warning", StringComparison.OrdinalIgnoreCase) ? RowTone.Warn
            : RowTone.Normal);

        _grid.CellDoubleClick += (_, e) =>
        {
            if (e.RowIndex >= 0) TriggerSelected(runRemediation: true);
        };
        _grid.KeyDown += (_, e) =>
        {
            if (e.KeyCode != Keys.Enter || _grid.CurrentRow is null) return;
            e.Handled = true;
            e.SuppressKeyPress = true;
            TriggerSelected(runRemediation: _fixButton.Visible);
        };

        var close = new Button { Text = "Close", DialogResult = DialogResult.Cancel };
        var exportCsv = new Button { Text = "Export CSV…" };
        exportCsv.Click += (_, _) => GridHelper.ExportGridToCsv(_grid, this, $"IIS-SSL-Problems-{Environment.MachineName}-{DateTime.Now:yyyyMMdd-HHmm}.csv");
        var copy = new Button { Text = "Copy all" };
        copy.Click += (_, _) =>
        {
            var text = _all.Count == 0
                ? "No problems found."
                : string.Join(Environment.NewLine, _all.Select((f, i) => $"{i + 1}. [{f.Severity}] {f.Category} | {f.Target}: {f.Message}"));
            Clipboard.SetText(text);
            copy.Text = "Copied";
        };
        _jumpButton.Click += (_, _) => TriggerSelected(runRemediation: false);
        _fixButton.Click += (_, _) => TriggerSelected(runRemediation: true);
        _suppressButton.Click += (_, _) => ToggleSuppression();
        _grid.SelectionChanged += (_, _) => UpdateButtons();
        _grid.CurrentCellChanged += (_, _) => UpdateButtons();

        var bottom = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, close, exportCsv, copy, _jumpButton, _fixButton, _suppressButton);
        GridHelper.StylePrimaryButton(_fixButton, minWidth: 150);

        Controls.Add(_grid);
        Controls.Add(filterBar);
        Controls.Add(banner);
        Controls.Add(bottom);
        CancelButton = close;

        ApplyFilter();
        UpdateButtons();
    }

    /// <summary>
    /// A quick fix needs one target: one binding, one mapping, one CCS binding or one site.
    /// Grouped findings (for example plain HTTP across several sites) only open their tab,
    /// so the fix button is hidden for them and the jump button names the tab instead.
    /// </summary>
    private static bool CanQuickFix(HealthFinding finding) =>
        finding.ActionKind is not (FindingActionKind.None or FindingActionKind.OpenHttpCoverage
            or FindingActionKind.HardenTls or FindingActionKind.OpenCisChecklist
            or FindingActionKind.OpenIisPatchCheck) &&
        (finding.SiteName.Length > 0 || finding.BindingInformation.Length > 0 || finding.EndpointKey.Length > 0);

    private void UpdateButtons()
    {
        var finding = _grid.CurrentRow?.DataBoundItem as HealthFinding;
        _fixButton.Visible = finding is not null && CanQuickFix(finding);
        _suppressButton.Enabled = finding is not null && (_onSuppress is not null || _onUnsuppress is not null);
        _suppressButton.Text = finding?.SuppressionActive == true ? "Remove acceptance" : "Accept risk…";
        _suppressButton.Visible = _onSuppress is not null || _onUnsuppress is not null;
        _jumpButton.Text = finding?.ActionKind switch
        {
            FindingActionKind.OpenHttpCoverage => "Open HTTP Coverage",
            FindingActionKind.HardenTls => "Open TLS Hardening",
            FindingActionKind.OpenCisChecklist => "Open CIS checklist",
            FindingActionKind.OpenIisPatchCheck => "Check IIS security patches",
            _ => "Jump to row"
        };
    }

    private void ApplyFilter()
    {
        var q = _filter.Text;
        var severity = _severityFilter.SelectedItem as string ?? "All severities";
        var category = _categoryFilter.SelectedItem as string ?? "All categories";
        var filtered = _all.Where(f =>
                (_showSuppressed.Checked || !f.SuppressionActive) &&
                (severity == "All severities" || f.Severity.Equals(severity, StringComparison.OrdinalIgnoreCase)) &&
                (category == "All categories" || f.Category.Equals(category, StringComparison.OrdinalIgnoreCase)) &&
                GridHelper.MatchesAny(q, f.Severity, f.Category, f.Target, f.Message, f.ActionLabel))
            .OrderBy(f => f.Severity.Equals("Critical", StringComparison.OrdinalIgnoreCase) ? 0
                : f.Severity.Equals("Warning", StringComparison.OrdinalIgnoreCase) ? 1
                : 2)
            .ThenBy(f => f.Category, StringComparer.OrdinalIgnoreCase)
            .ThenBy(f => f.Target, StringComparer.OrdinalIgnoreCase);
        GridHelper.Bind(_grid, filtered);
    }

    private static string BuildSummary(IReadOnlyList<HealthFinding> findings, int bindingCount)
    {
        var critical = findings.Count(f => f.Severity.Equals("Critical", StringComparison.OrdinalIgnoreCase) && !f.SuppressionActive);
        var warnings = findings.Count(f => f.Severity.Equals("Warning", StringComparison.OrdinalIgnoreCase) && !f.SuppressionActive);
        var accepted = findings.Count(f => f.SuppressionActive);
        return $"Checked {bindingCount} secure website(s). Found {critical} urgent problem(s) and {warnings} thing(s) to look at" +
               (accepted > 0 ? $" ({accepted} accepted risk(s) are hidden until their review date)" : "") +
               ". Urgent items are first. Pick a row to see what to do. Choose 'Fix this problem…' only after you read the row.";
    }

    private void ToggleSuppression()
    {
        if (_grid.CurrentRow?.DataBoundItem is not HealthFinding finding)
        {
            MessageBox.Show(this, "Pick a problem in the list first.", "Nothing picked", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        if (finding.SuppressionActive)
        {
            if (_onUnsuppress is null) return;
            if (MessageBox.Show(this,
                    $"Remove the accepted risk for '{finding.Category} — {finding.Target}'? The finding returns to the queue.",
                    "Remove acceptance", MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                return;

            _onUnsuppress(finding);
            ApplyFilter();
            UpdateButtons();
            return;
        }

        if (_onSuppress is null) return;

        using var dialog = new SuppressFindingDialog(finding);
        if (dialog.ShowDialog(this) != DialogResult.OK) return;

        _onSuppress(finding, dialog.Reason, dialog.ReviewLocal);
        ApplyFilter();
        UpdateButtons();
    }

    protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
    {
        if (keyData == (Keys.Control | Keys.F))
        {
            _filter.Focus();
            _filter.SelectAll();
            return true;
        }
        return base.ProcessCmdKey(ref msg, keyData);
    }

    private void TriggerSelected(bool runRemediation)
    {
        if (_grid.CurrentRow?.DataBoundItem is not HealthFinding finding)
        {
            MessageBox.Show(this, "Pick a problem in the list first.", "Nothing picked", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }
        Close();
        _onExecuteFinding(finding, runRemediation);
    }
}
