using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.UI;

/// <summary>
/// Asks for the reason and the review date of an accepted risk. The reason is required, and the
/// review date must be in the future so the finding is not suppressed with no end.
/// </summary>
public sealed class SuppressFindingDialog : Form
{
    private readonly TextBox _reason = new()
    {
        Multiline = true,
        Height = 90,
        Dock = DockStyle.Fill,
        PlaceholderText = "Why is this risk accepted? For example: legacy client contract runs until March."
    };
    private readonly DateTimePicker _review = new()
    {
        Format = DateTimePickerFormat.Short,
        Width = 140
    };

    public string Reason { get; private set; } = "";
    public DateTime ReviewLocal { get; private set; }

    public SuppressFindingDialog(HealthFinding finding)
    {
        Text = "Accept risk for this finding";
        GridHelper.ApplyAppIcon(this);
        Width = 620;
        Height = 360;
        MinimumSize = new Size(520, 320);
        StartPosition = FormStartPosition.CenterParent;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;

        var banner = GridHelper.CreateBanner(new Label
        {
            Text = $"{finding.Severity}: {finding.Category} — {finding.Target}. " +
                   "The finding leaves the Overview queue until the review date. It stays in Findings and in the journal."
        }, shaded: true);

        _review.MinDate = DateTime.Today.AddDays(1);
        _review.Value = DateTime.Today.AddDays(90);

        var body = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 2,
            RowCount = 3,
            Padding = new Padding(10, 8, 10, 8)
        };
        body.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 110));
        body.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        body.RowStyles.Add(new RowStyle(SizeType.Absolute, 26));
        body.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        body.RowStyles.Add(new RowStyle(SizeType.Absolute, 34));

        body.Controls.Add(new Label { Text = "Reason:", AutoSize = true, Anchor = AnchorStyles.Left }, 0, 0);
        body.Controls.Add(_reason, 1, 1);
        body.Controls.Add(new Label { Text = "Review date:", AutoSize = true, Anchor = AnchorStyles.Left }, 0, 2);
        body.Controls.Add(_review, 1, 2);

        var ok = new Button { Text = "Accept risk", DialogResult = DialogResult.OK };
        var cancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel };
        ok.Click += (_, _) =>
        {
            if (!ValidateInput())
            {
                DialogResult = DialogResult.None;
            }
        };
        var bottom = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, cancel, ok);
        GridHelper.StylePrimaryButton(ok, minWidth: 112);

        Controls.Add(body);
        Controls.Add(banner);
        Controls.Add(bottom);
        AcceptButton = ok;
        CancelButton = cancel;
    }

    private bool ValidateInput()
    {
        if (_reason.Text.Trim().Length < 5)
        {
            MessageBox.Show(this, "Enter a reason with at least 5 characters.", "Reason needed",
                MessageBoxButtons.OK, MessageBoxIcon.Warning);
            _reason.Focus();
            return false;
        }

        var review = _review.Value.Date;
        if (review <= DateTime.Today)
        {
            MessageBox.Show(this, "Pick a review date after today.", "Review date needed",
                MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return false;
        }

        Reason = _reason.Text.Trim();
        ReviewLocal = review;
        return true;
    }
}
