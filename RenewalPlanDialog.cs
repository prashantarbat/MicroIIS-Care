using MicronIISSSLManager.Models;
using MicronIISSSLManager.UI;

namespace MicronIISSSLManager;

/// <summary>
/// Shows the dry-run renewal plan for one binding. Read-only: the plan was built from the handoff
/// folder, the last CCS read and the PFX itself. This dialog writes nothing, starts no client and
/// holds no credential.
/// </summary>
public sealed class RenewalPlanDialog : Form
{
    private readonly Label _summary = new();

    public RenewalPlanDialog(RenewalRun plan)
    {
        Text = plan.Ready ? "Renewal plan (dry run) — ready" : "Renewal plan (dry run)";
        GridHelper.ApplyAppIcon(this);
        Width = 940;
        // Six steps at the default width take about 400px of grid; below that the last step would
        // need scrolling. A refusal with no steps is just its reason.
        Height = plan.Steps.Count > 0 ? 620 : 320;
        MinimumSize = plan.Steps.Count > 0 ? new Size(720, 380) : new Size(720, 260);
        StartPosition = FormStartPosition.CenterParent;

        _summary.Dock = DockStyle.Top;
        _summary.Padding = new Padding(10, 8, 10, 4);
        _summary.Text =
            (plan.Error.Length > 0 ? plan.Summary + Environment.NewLine + plan.Error : plan.Summary) +
            Environment.NewLine + Environment.NewLine +
            $"Source: {plan.Provider}.";

        // Columns are declared, not generated: the fill weights below have to exist before the rows
        // are bound, or every column keeps an equal share and pushes long step text into a third of
        // the width.
        var steps = new DataGridView
        {
            Dock = DockStyle.Fill,
            AutoGenerateColumns = false
        };
        GridHelper.ConfigureAppearance(steps);
        steps.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;
        steps.AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.AllCells;
        steps.DefaultCellStyle.WrapMode = DataGridViewTriState.True;
        steps.DataSource = plan.Steps.ToList();
        steps.Columns.AddRange(
            new DataGridViewTextBoxColumn
            {
                Name = "Step",
                HeaderText = "Step",
                DataPropertyName = "Step",
                FillWeight = 80,
                MinimumWidth = 80
            },
            new DataGridViewTextBoxColumn
            {
                Name = "Detail",
                HeaderText = "What it does",
                DataPropertyName = "Detail",
                FillWeight = 620,
                MinimumWidth = 220
            },
            new DataGridViewTextBoxColumn
            {
                Name = "Writes",
                HeaderText = "Writes",
                DataPropertyName = "Writes",
                FillWeight = 50,
                MinimumWidth = 55
            });

        // A refusal raised before any step exists leaves nothing to list; an empty grid reads as a
        // broken dialog, so the reason in the summary is the whole body.
        steps.Visible = plan.Steps.Count > 0;

        var note = new Label
        {
            Text = "Dry run: nothing was written to the store, the handoff folder or IIS, and no renewal client was started."
        };
        var close = new Button
        {
            Text = "Close",
            DialogResult = DialogResult.Cancel
        };
        var bar = GridHelper.CreateCaptionActionBar(note, DockStyle.Bottom, shaded: true, close);

        Controls.Add(steps);
        Controls.Add(_summary);
        Controls.Add(bar);
        CancelButton = close;
    }

    /// <summary>
    /// Sizes the summary to its own text. A refusal is the longest thing the dialog shows, and a fixed
    /// height clipped it once the window was narrowed to its minimum.
    /// </summary>
    protected override void OnLayout(LayoutEventArgs e)
    {
        base.OnLayout(e);

        var width = _summary.Width - _summary.Padding.Horizontal - 4;
        if (width <= 0) return;

        var height = TextRenderer.MeasureText(
                         _summary.Text,
                         _summary.Font,
                         new Size(width, int.MaxValue),
                         TextFormatFlags.WordBreak).Height +
                     _summary.Padding.Vertical;

        if (_summary.Height != height)
            _summary.Height = height;
    }
}
