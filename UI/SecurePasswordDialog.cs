using System.Security;

namespace MicronIISSSLManager.UI;

/// <summary>
/// Prompts for a PFX or CCS password and returns it as a read-only <see cref="SecureString"/>
/// so callers never hold plaintext passwords in managed fields.
/// </summary>
public sealed class SecurePasswordDialog : Form
{
    private readonly TextBox _password = new() { UseSystemPasswordChar = true, Dock = DockStyle.Top };

    public SecureString? Password { get; private set; }

    public SecurePasswordDialog(string title = "PFX password", string prompt = "Enter PFX password (leave blank if none):")
    {
        Text = title;
        GridHelper.ApplyAppIcon(this);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        StartPosition = FormStartPosition.CenterParent;
        MaximizeBox = false;
        MinimizeBox = false;
        ClientSize = new Size(440, 155);

        var body = new Panel { Dock = DockStyle.Fill, Padding = new Padding(14) };
        var label = new Label { Text = prompt, Dock = DockStyle.Top, AutoSize = true, Padding = new Padding(0, 0, 0, 8) };
        body.Controls.Add(_password);
        body.Controls.Add(label);

        var ok = new Button { Text = "OK", DialogResult = DialogResult.OK };
        var cancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel };
        var bar = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, ok, cancel);

        Controls.Add(body);
        Controls.Add(bar);
        AcceptButton = ok;
        CancelButton = cancel;
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (DialogResult == DialogResult.OK && _password.Text.Length > 0)
        {
            var secure = new SecureString();
            foreach (var c in _password.Text)
                secure.AppendChar(c);
            secure.MakeReadOnly();
            Password = secure;
        }
        base.OnFormClosing(e);
    }
}
