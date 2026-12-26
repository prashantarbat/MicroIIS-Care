using System.Security;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.UI;

public sealed class CcsSettingsDialog : Form
{
    private readonly TextBox _path = new() { Width = 320 };
    private readonly TextBox _identity = new() { Width = 380 };
    private readonly TextBox _sharePassword = new() { Width = 220, UseSystemPasswordChar = true };
    private readonly TextBox _keyPassword = new() { Width = 220, UseSystemPasswordChar = true };
    private readonly Label _testResult = new() { AutoSize = true, ForeColor = Color.DimGray };

    public string StorePath => _path.Text.Trim();
    public string ShareIdentity => _identity.Text.Trim();
    public bool HasSharePassword => _sharePassword.Text.Length > 0;
    public bool HasPrivateKeyPassword => _keyPassword.Text.Length > 0;
    public bool ClearRequested { get; private set; }

    /// <summary>Set when the dialog is accepted; the caller disposes them after the transition.</summary>
    public SecureString? SharePassword { get; private set; }
    public SecureString? PrivateKeyPassword { get; private set; }

    public CcsSettingsDialog(CcsState state)
    {
        Text = state.Enabled ? "Shared certificate folder settings" : "Turn on the shared certificate folder";
        GridHelper.ApplyAppIcon(this);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        StartPosition = FormStartPosition.CenterParent;
        MaximizeBox = false;
        MinimizeBox = false;
        ClientSize = new Size(700, 355);

        _path.Text = state.StorePath;
        _identity.Text = state.IdentityName;

        var pathPanel = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 3,
            RowCount = 1
        };
        pathPanel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        pathPanel.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        pathPanel.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        _path.Dock = DockStyle.Fill;
        _path.Anchor = AnchorStyles.Left | AnchorStyles.Right;
        var browse = new Button { Text = "Browse…", Anchor = AnchorStyles.Right };
        var testBtn = new Button { Text = "Test path", Anchor = AnchorStyles.Right };
        GridHelper.StyleButton(browse, minWidth: 108);
        GridHelper.StyleButton(testBtn, minWidth: 108);
        testBtn.Text = "Check folder";
        browse.Text = "Choose folder…";
        browse.Click += (_, _) =>
        {
            using var dlg = new FolderBrowserDialog { Description = "Choose the shared folder that holds your certificate files", InitialDirectory = _path.Text };
            if (dlg.ShowDialog(this) == DialogResult.OK)
                _path.Text = dlg.SelectedPath;
        };
        testBtn.Click += (_, _) => TestStorePath();
        pathPanel.Controls.Add(_path, 0, 0);
        pathPanel.Controls.Add(testBtn, 1, 0);
        pathPanel.Controls.Add(browse, 2, 0);

        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 2,
            RowCount = 6,
            Padding = new Padding(14)
        };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 150));
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

        void AddRow(int row, string label, Control control)
        {
            layout.Controls.Add(
                new Label { Text = label, AutoSize = true, Anchor = AnchorStyles.Left, Margin = new Padding(0, 6, 6, 6) },
                0, row);
            control.Anchor = AnchorStyles.Left | AnchorStyles.Right;
            layout.Controls.Add(control, 1, row);
        }

        AddRow(0, "Certificate folder", pathPanel);
        AddRow(1, "User name for the shared folder", _identity);
        AddRow(2, "Password for the shared folder", _sharePassword);
        AddRow(3, "Password for the .pfx files", _keyPassword);

        layout.SetColumnSpan(_testResult, 2);
        layout.Controls.Add(_testResult, 0, 4);

        var hint = new Label
        {
            Text = "Type the full path of the folder that IIS reads certificates from, for example C:\\Certificates or \\\\server\\share. IIS looks there for a file named after each website address. Leave a password blank to keep the current one. Use 'Clear settings…' to remove the saved folder and passwords.",
            AutoSize = true,
            MaximumSize = new Size(580, 0),
            Margin = new Padding(0, 8, 0, 0)
        };
        layout.SetColumnSpan(hint, 2);
        layout.Controls.Add(hint, 0, 5);

        var ok = new Button { Text = "Continue", DialogResult = DialogResult.OK };
        var cancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel };
        var clearBtn = new Button { Text = "Clear settings…" };
        clearBtn.Click += (_, _) =>
        {
            ClearRequested = true;
            DialogResult = DialogResult.OK;
            Close();
        };

        var buttons = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, ok, cancel, clearBtn);

        Controls.Add(layout);
        Controls.Add(buttons);
        AcceptButton = ok;
        CancelButton = cancel;
    }

    private void TestStorePath()
    {
        var path = StorePath;
        if (path.Length == 0)
        {
            _testResult.ForeColor = Color.DarkRed;
            _testResult.Text = "Type a folder path first.";
            return;
        }

        try
        {
            if (!Directory.Exists(path))
            {
                _testResult.ForeColor = Color.DarkRed;
                _testResult.Text = $"MICRON cannot find or open this folder with the current user: {path}";
                return;
            }

            var pfxCount = Directory.EnumerateFiles(path, "*.pfx", SearchOption.TopDirectoryOnly).Count();
            _testResult.ForeColor = Color.DarkGreen;
            _testResult.Text = $"Good: MICRON opened the folder and found {pfxCount} .pfx file(s) in {path}.";
        }
        catch (Exception ex)
        {
            _testResult.ForeColor = Color.DarkRed;
            _testResult.Text = $"MICRON could not check the folder: {ex.Message}";
        }
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (DialogResult == DialogResult.OK && !ClearRequested)
        {
            SharePassword = ToSecure(_sharePassword.Text);
            PrivateKeyPassword = ToSecure(_keyPassword.Text);
        }
        base.OnFormClosing(e);
    }

    private static SecureString? ToSecure(string value)
    {
        if (value.Length == 0) return null;
        var secure = new SecureString();
        foreach (var character in value)
            secure.AppendChar(character);
        secure.MakeReadOnly();
        return secure;
    }
}

public sealed class CcsStoreFileDialog : Form
{
    private readonly TextBox _file = new() { Width = 400 };
    private readonly TextBox _host = new() { Width = 260 };
    private readonly TextBox _password = new() { Width = 220, UseSystemPasswordChar = true };

    public string StoreFile => _file.Text.Trim();
    public string HostName => _host.Text.Trim();
    public SecureString? PfxPassword { get; private set; }

    public CcsStoreFileDialog(string storePath, string hostName)
    {
        Text = "Add a certificate file to the shared folder";
        GridHelper.ApplyAppIcon(this);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        StartPosition = FormStartPosition.CenterParent;
        MaximizeBox = false;
        MinimizeBox = false;
        ClientSize = new Size(700, 290);

        _host.Text = hostName;

        var browse = new Button { Text = "Browse…", Anchor = AnchorStyles.Right };
        GridHelper.StyleButton(browse, minWidth: 82);
        browse.Click += (_, _) =>
        {
            using var picker = new OpenFileDialog
            {
                Filter = "Certificate file (*.pfx;*.p12)|*.pfx;*.p12",
                Title = "Choose the certificate file"
            };
            if (picker.ShowDialog(this) == DialogResult.OK)
                _file.Text = picker.FileName;
        };

        _file.Dock = DockStyle.Fill;
        _file.Anchor = AnchorStyles.Left | AnchorStyles.Right;
        var fileRow = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 2,
            RowCount = 1
        };
        fileRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        fileRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        fileRow.Controls.Add(_file, 0, 0);
        fileRow.Controls.Add(browse, 1, 0);

        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 2,
            RowCount = 4,
            Padding = new Padding(14)
        };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 120));
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

        void AddRow(int row, string label, Control control)
        {
            layout.Controls.Add(
                new Label { Text = label, AutoSize = true, Anchor = AnchorStyles.Left, Margin = new Padding(0, 6, 6, 6) },
                0, row);
            control.Anchor = AnchorStyles.Left | AnchorStyles.Right;
            layout.Controls.Add(control, 1, row);
        }

        AddRow(0, "Certificate file (.pfx)", fileRow);
        AddRow(1, "Website address (host name)", _host);
        AddRow(2, "Password for the .pfx file", _password);

        var hint = new Label
        {
            Text = $"MICRON copies the certificate file to {storePath} and names it after the website address (for example shop.example.com.pfx). It does not overwrite an existing file. To replace an old certificate, use the renewal steps. If the shared folder needs a password to read the secret key, every file must use that same password. MICRON uses the password only to open this file. It does not write the password to a log or save it.",
            AutoSize = true,
            MaximumSize = new Size(470, 0),
            Margin = new Padding(0, 10, 0, 0)
        };
        layout.SetColumnSpan(hint, 2);
        layout.Controls.Add(hint, 0, 3);

        var ok = new Button { Text = "Add this file", DialogResult = DialogResult.OK };
        var cancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel };
        var buttons = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, ok, cancel);

        Controls.Add(layout);
        Controls.Add(buttons);
        AcceptButton = ok;
        CancelButton = cancel;
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (DialogResult == DialogResult.OK && _password.Text.Length > 0)
        {
            var secure = new SecureString();
            foreach (var character in _password.Text)
                secure.AppendChar(character);
            secure.MakeReadOnly();
            PfxPassword = secure;
        }
        base.OnFormClosing(e);
    }
}

/// <summary>Lets the user choose among multiple SAN-matching filenames when renaming a CCS file.</summary>
public sealed class RenameChoiceDialog : Form
{
    private readonly ComboBox _choices = new() { DropDownStyle = ComboBoxStyle.DropDownList, Dock = DockStyle.Top };

    public string SelectedName => _choices.SelectedItem as string ?? "";

    public RenameChoiceDialog(string currentName, IReadOnlyList<string> candidates)
    {
        Text = $"Choose a file name for {currentName}";
        GridHelper.ApplyAppIcon(this);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        StartPosition = FormStartPosition.CenterParent;
        MaximizeBox = false;
        MinimizeBox = false;
        ClientSize = new Size(480, 175);

        foreach (var c in candidates)
            _choices.Items.Add(c);
        if (_choices.Items.Count > 0)
            _choices.SelectedIndex = 0;

        var body = new Panel { Dock = DockStyle.Fill, Padding = new Padding(14) };
        body.Controls.Add(_choices);
        body.Controls.Add(new Label
        {
            Text = $"The certificate in {currentName} covers more than one web address. Pick the file name to use for it:",
            Dock = DockStyle.Top,
            Height = 44
        });

        var ok = new Button { Text = "Use this name", DialogResult = DialogResult.OK };
        var cancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel };
        var bar = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, ok, cancel);

        Controls.Add(body);
        Controls.Add(bar);
        AcceptButton = ok;
        CancelButton = cancel;
    }
}
