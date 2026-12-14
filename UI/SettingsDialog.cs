using MicronIISSSLManager.Services;

namespace MicronIISSSLManager.UI;

/// <summary>
/// Lets the operator configure renewal and backup preferences, the external ACME client path,
/// and the renewal handoff folder.
/// </summary>
public sealed class SettingsDialog : Form
{
    private readonly NumericUpDown _windowDays = new() { Minimum = 1, Maximum = 365, Width = 100 };
    private readonly TextBox _handoff = new() { Width = 380 };
    private readonly TextBox _backup = new() { Width = 380 };
    private readonly NumericUpDown _retentionDays = new() { Minimum = 0, Maximum = 3650, Width = 100 };
    private readonly NumericUpDown _keepMin = new() { Minimum = 1, Maximum = 100, Width = 100 };
    private readonly TextBox _acmeClientPath = new() { Width = 460 };
    private readonly TextBox _remoteServers = new() { Width = 460, PlaceholderText = "e.g. web01, web02.corp.local (comma-separated for Web Farm audit)" };

    public AppSettings ResultSettings { get; private set; }

    public SettingsDialog(AppSettings current)
    {
        ResultSettings = current;
        Text = "Application Settings";
        GridHelper.ApplyAppIcon(this);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        StartPosition = FormStartPosition.CenterParent;
        MaximizeBox = false;
        MinimizeBox = false;
        ClientSize = new Size(780, 470);

        var norm = current.Normalized();
        _windowDays.Value = norm.RenewalWindowDays;
        _handoff.Text = norm.HandoffFolder;
        _backup.Text = norm.BackupFolder;
        _retentionDays.Value = norm.BackupRetentionDays;
        _keepMin.Value = norm.BackupKeepMinPerTarget;
        _acmeClientPath.Text = norm.AcmeClientPath;
        _remoteServers.Text = norm.RemoteServers;

        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 2,
            RowCount = 8,
            Padding = new Padding(14)
        };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 210));
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

        void AddRow(int row, string label, Control control)
        {
            layout.Controls.Add(
                new Label { Text = label, AutoSize = true, Anchor = AnchorStyles.Left, Margin = new Padding(0, 6, 6, 6) },
                0, row);
            control.Anchor = AnchorStyles.Left | AnchorStyles.Right;
            layout.Controls.Add(control, 1, row);
        }

        AddRow(0, "Renewal window (days)", _windowDays);
        AddRow(1, "Renewal handoff folder", MakeFolderPicker(_handoff, "Select renewal handoff folder"));
        AddRow(2, "Backup folder", MakeFolderPicker(_backup, "Select backup folder"));
        AddRow(3, "Backup retention (days, 0=keep)", _retentionDays);
        AddRow(4, "Min backups kept per target", _keepMin);
        AddRow(5, "ACME client executable", MakeExecutablePicker(_acmeClientPath));
        AddRow(6, "Web-farm servers", _remoteServers);

        var note = new Label
        {
            Text = $"Select the installed wacs.exe or Certify client. Configure ACME accounts, issuance, renewals, and PFX export inside that client; only its executable path is stored here. Export renewed PFX files to the handoff folder above.\nSettings file: {AppSettingsService.DefaultSettingsPath}",
            AutoSize = true,
            MaximumSize = new Size(730, 0),
            Margin = new Padding(0, 8, 0, 0)
        };
        layout.SetColumnSpan(note, 2);
        layout.Controls.Add(note, 0, 7);

        var ok = new Button { Text = "Save", DialogResult = DialogResult.OK };
        var cancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel };
        var reset = new Button { Text = "Reset defaults" };
        reset.Click += (_, _) =>
        {
            var def = new AppSettings();
            _windowDays.Value = def.RenewalWindowDays;
            _handoff.Text = def.HandoffFolder;
            _backup.Text = def.BackupFolder;
            _retentionDays.Value = def.BackupRetentionDays;
            _keepMin.Value = def.BackupKeepMinPerTarget;
            _acmeClientPath.Text = def.AcmeClientPath;
            _remoteServers.Text = def.RemoteServers;
        };

        var buttons = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, ok, cancel, reset);

        Controls.Add(layout);
        Controls.Add(buttons);
        AcceptButton = ok;
        CancelButton = cancel;
    }

    private Panel MakeFolderPicker(TextBox box, string description)
    {
        var panel = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 2,
            RowCount = 1
        };
        panel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        panel.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        box.Dock = DockStyle.Fill;
        box.Anchor = AnchorStyles.Left | AnchorStyles.Right;
        var browse = new Button { Text = "Browse…", Anchor = AnchorStyles.Right };
        GridHelper.StyleButton(browse, minWidth: 82);
        browse.Click += (_, _) =>
        {
            using var dlg = new FolderBrowserDialog { Description = description, InitialDirectory = box.Text };
            if (dlg.ShowDialog(this) == DialogResult.OK)
                box.Text = dlg.SelectedPath;
        };
        panel.Controls.Add(box, 0, 0);
        panel.Controls.Add(browse, 1, 0);
        return panel;
    }

    private Panel MakeExecutablePicker(TextBox box)
    {
        var panel = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 2,
            RowCount = 1
        };
        panel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        panel.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        box.Dock = DockStyle.Fill;
        box.Anchor = AnchorStyles.Left | AnchorStyles.Right;
        var browse = new Button { Text = "Browse…", Anchor = AnchorStyles.Right };
        GridHelper.StyleButton(browse, minWidth: 82);
        browse.Click += (_, _) =>
        {
            using var dlg = new OpenFileDialog
            {
                Filter = "win-acme or Certify client (wacs.exe;Certify.exe)|wacs.exe;Certify.exe|Executables (*.exe)|*.exe",
                Title = "Select the installed ACME client",
                CheckFileExists = true,
                FileName = box.Text
            };
            if (dlg.ShowDialog(this) == DialogResult.OK)
                box.Text = dlg.FileName;
        };
        panel.Controls.Add(box, 0, 0);
        panel.Controls.Add(browse, 1, 0);
        return panel;
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (DialogResult == DialogResult.OK)
        {
            ResultSettings = (ResultSettings with
            {
                RenewalWindowDays = (int)_windowDays.Value,
                HandoffFolder = _handoff.Text.Trim(),
                BackupFolder = _backup.Text.Trim(),
                BackupRetentionDays = (int)_retentionDays.Value,
                BackupKeepMinPerTarget = (int)_keepMin.Value,
                AcmeClientPath = _acmeClientPath.Text.Trim(),
                RemoteServers = _remoteServers.Text.Trim()
            }).Normalized();
        }
        base.OnFormClosing(e);
    }
}
