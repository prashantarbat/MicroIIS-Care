using System.Security;
using MicronIISSSLManager.Services;

namespace MicronIISSSLManager.UI;

/// <summary>
/// C#-only self-signed Server Authentication certificate creator (replaces PowerShell
/// <c>New-SelfSignedCertificate</c> with .NET <c>CertificateRequest</c>).
/// </summary>
public sealed class SelfSignedCertDialog : Form
{
    private readonly TextBox _cn = new() { Width = 360, PlaceholderText = "e.g. app.internal.local" };
    private readonly TextBox _sans = new() { Width = 360, PlaceholderText = "e.g. app.internal.local, *.internal.local, 127.0.0.1" };
    private readonly TextBox _friendly = new() { Width = 360, PlaceholderText = "Optional IIS friendly name" };
    private readonly ComboBox _algorithm = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 180 };
    private readonly NumericUpDown _days = new() { Minimum = 1, Maximum = 3650, Value = 365, Width = 90 };
    private readonly CheckBox _installLocal = new() { Text = "Add this certificate to this computer so IIS can use it (needs administrator rights)", Checked = true, AutoSize = true };
    private readonly CheckBox _exportable = new() { Text = "Allow the secret key to be exported later", Checked = false, AutoSize = true };
    private readonly CheckBox _savePfx = new() { Text = "Also save a .pfx copy of the certificate (optional password):", Checked = false, AutoSize = true };
    private readonly TextBox _pfxPath = new() { Width = 290, Enabled = false, PlaceholderText = @"C:\Temp\cert.pfx" };
    private readonly Button _browsePfx = new() { Text = "Browse…", Enabled = false };
    private readonly TextBox _pfxPassword = new() { Width = 220, Enabled = false, UseSystemPasswordChar = true, PlaceholderText = "Optional PFX password" };

    public SelfSignedCertDialog(string? suggestedHost = null)
    {
        Text = "Create a test certificate (self-signed)";
        GridHelper.ApplyAppIcon(this);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        StartPosition = FormStartPosition.CenterParent;
        AutoSize = true;
        AutoSizeMode = AutoSizeMode.GrowAndShrink;
        Padding = new Padding(12);

        if (!string.IsNullOrWhiteSpace(suggestedHost))
        {
            var clean = suggestedHost.Trim();
            _cn.Text = clean;
            _sans.Text = clean;
            _friendly.Text = $"MICRON {clean}";
        }

        foreach (var alg in SelfSignedCertService.SupportedAlgorithms)
            _algorithm.Items.Add(alg);
        _algorithm.SelectedIndex = 0;

        _savePfx.CheckedChanged += (_, _) =>
        {
            var on = _savePfx.Checked;
            _pfxPath.Enabled = on;
            _browsePfx.Enabled = on;
            _pfxPassword.Enabled = on;
        };

        _browsePfx.Click += (_, _) =>
        {
            using var sfd = new SaveFileDialog
            {
                Filter = "PFX certificate (*.pfx)|*.pfx",
                FileName = string.IsNullOrWhiteSpace(_cn.Text) ? "self-signed.pfx" : $"{_cn.Text.Trim().Replace("*.", "_.")}.pfx"
            };
            if (sfd.ShowDialog(this) == DialogResult.OK)
                _pfxPath.Text = sfd.FileName;
        };

        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 2
        };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

        var intro = new Label
        {
            AutoSize = true,
            MaximumSize = new Size(520, 0),
            Margin = new Padding(0, 0, 0, 10),
            Text = "A test certificate lets a website use HTTPS on an internal network or test server. Visitors will see a warning because this certificate is not from a trusted authority. Do not use it for a public website."
        };
        layout.Controls.Add(intro, 0, 0);
        layout.SetColumnSpan(intro, 2);

        AddRow(layout, 1, "1. Main web address:", _cn);
        AddRow(layout, 2, "2. Other web addresses it covers:", _sans);
        AddRow(layout, 3, "3. Friendly name (shown in lists, optional):", _friendly);
        AddRow(layout, 4, "4. Key type:", _algorithm);
        AddRow(layout, 5, "5. How many days it is valid:", _days);

        var optionsPanel = new FlowLayoutPanel
        {
            FlowDirection = FlowDirection.TopDown,
            AutoSize = true,
            WrapContents = false,
            Margin = new Padding(0, 6, 0, 6)
        };
        optionsPanel.Controls.Add(_installLocal);
        optionsPanel.Controls.Add(_exportable);
        optionsPanel.Controls.Add(_savePfx);

        var pfxRow = new FlowLayoutPanel { FlowDirection = FlowDirection.LeftToRight, AutoSize = true, WrapContents = false };
        pfxRow.Controls.Add(_pfxPath);
        pfxRow.Controls.Add(_browsePfx);
        optionsPanel.Controls.Add(pfxRow);
        optionsPanel.Controls.Add(_pfxPassword);

        layout.Controls.Add(optionsPanel, 0, 6);
        layout.SetColumnSpan(optionsPanel, 2);

        var createBtn = new Button { Text = "Create test certificate" };
        var cancelBtn = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel };
        GridHelper.StylePrimaryButton(createBtn, minWidth: 140);
        createBtn.Click += (_, _) => OnSubmit();

        var btnBar = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, cancelBtn, createBtn);
        layout.Controls.Add(btnBar, 0, 7);
        layout.SetColumnSpan(btnBar, 2);

        Controls.Add(layout);
        AcceptButton = createBtn;
        CancelButton = cancelBtn;
    }

    public SelfSignedCertOptions BuildOptions()
    {
        SecureString? pwd = null;
        if (_savePfx.Checked && _pfxPassword.Text.Length > 0)
        {
            pwd = new SecureString();
            foreach (var ch in _pfxPassword.Text)
                pwd.AppendChar(ch);
            pwd.MakeReadOnly();
        }

        return new SelfSignedCertOptions(
            _cn.Text.Trim(),
            SelfSignedCertService.ParseSubjectAltNames(_sans.Text),
            _friendly.Text.Trim(),
            _algorithm.SelectedItem?.ToString() ?? "RSA 2048",
            (int)_days.Value,
            _exportable.Checked,
            _installLocal.Checked,
            _savePfx.Checked ? _pfxPath.Text.Trim() : null,
            pwd);
    }

    private void OnSubmit()
    {
        if (!_installLocal.Checked && !_savePfx.Checked)
        {
            MessageBox.Show(this, "Choose at least one place to save the certificate: add it to this computer, or save a .pfx copy.", "Nothing picked", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        if (string.IsNullOrWhiteSpace(_cn.Text) && string.IsNullOrWhiteSpace(_sans.Text))
        {
            MessageBox.Show(this, "Type at least one web address for the certificate.", "Web address needed", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        if (_savePfx.Checked && string.IsNullOrWhiteSpace(_pfxPath.Text))
        {
            MessageBox.Show(this, "Choose where to save the .pfx file, or clear the .pfx check box.", "File path needed", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        DialogResult = DialogResult.OK;
        Close();
    }

    private static void AddRow(TableLayoutPanel panel, int row, string label, Control control)
    {
        panel.Controls.Add(new Label { Text = label, AutoSize = true, Anchor = AnchorStyles.Left, Margin = new Padding(0, 6, 8, 4) }, 0, row);
        panel.Controls.Add(control, 1, row);
    }
}
