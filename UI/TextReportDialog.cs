namespace MicronIISSSLManager.UI;

/// <summary>
/// Copyable multi-line diagnostic viewer used for topology health findings, full status
/// explanations, and operational reports so long details are never truncated.
/// </summary>
public sealed class TextReportDialog : Form
{
    public TextReportDialog(string title, string header, string body)
    {
        Text = title;
        GridHelper.ApplyAppIcon(this);
        Width = 820;
        Height = 520;
        MinimumSize = new Size(560, 360);
        StartPosition = FormStartPosition.CenterParent;

        var top = GridHelper.CreateBanner(new Label { Text = header }, shaded: true);

        var box = new TextBox
        {
            Dock = DockStyle.Fill,
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Both,
            WordWrap = true,
            Font = new Font("Consolas", 9.5f),
            BackColor = SystemColors.Window,
            Text = body
        };

        var close = new Button { Text = "Close", DialogResult = DialogResult.Cancel };
        var copy = new Button { Text = "Copy all" };
        copy.Click += (_, _) =>
        {
            Clipboard.SetText(body);
            copy.Text = "Copied";
        };
        var bar = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, close, copy);

        Controls.Add(box);
        Controls.Add(top);
        Controls.Add(bar);
        CancelButton = close;
    }
}
