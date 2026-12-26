using MicronIISSSLManager.Services;

namespace MicronIISSSLManager.UI;

/// <summary>
/// Lets the user set renewal reminders, file folders, backup copies, the optional renewal tool,
/// and the optional list of other servers. Every setting is still saved in the same place.
/// </summary>
public sealed class SettingsDialog : Form
{
    private readonly NumericUpDown _windowDays = new() { Minimum = 1, Maximum = 365, Width = 110 };
    private readonly TextBox _handoff = new() { Width = 380 };
    private readonly TextBox _backup = new() { Width = 380 };
    private readonly NumericUpDown _retentionDays = new() { Minimum = 0, Maximum = 3650, Width = 110 };
    private readonly NumericUpDown _keepMin = new() { Minimum = 1, Maximum = 100, Width = 110 };
    private readonly TextBox _acmeClientPath = new() { Width = 460 };
    private readonly TextBox _remoteServers = new() { Width = 460, PlaceholderText = "For example: web01, web02.corp.local (leave blank if you only use this computer)" };
    private readonly TextBox _proxyUrl = new() { Width = 380, PlaceholderText = "Optional corporate HTTP proxy (e.g. http://proxy.corp:8080)" };
    private readonly CheckBox _proxyDefaultCreds = new() { Text = "Send current Windows credentials to proxy", AutoSize = true };
    private readonly CheckBox _showWelcome = new() { Text = "Show welcome chooser on startup", AutoSize = true };
    private readonly CheckBox _trayMonitor = new() { Text = "Minimize to tray & watch expiry / patch status", AutoSize = true };
    private readonly TextBox _orgName = new() { Width = 380, PlaceholderText = "Optional company or team name shown on PDF reports" };
    private readonly TextBox _reportFooter = new() { Width = 380, PlaceholderText = "Optional custom compliance footer on PDF pages" };
    private readonly CheckBox _highContrast = new() { Text = "Large-text / high-contrast accessibility UI mode", AutoSize = true };

    public AppSettings ResultSettings { get; private set; }

    public SettingsDialog(AppSettings current)
    {
        ResultSettings = current;
        Text = "Settings";
        GridHelper.ApplyAppIcon(this);
        FormBorderStyle = FormBorderStyle.Sizable;
        StartPosition = FormStartPosition.CenterParent;
        MaximizeBox = false;
        MinimizeBox = false;
        ClientSize = new Size(880, 760);
        MinimumSize = new Size(760, 600);
        BackColor = Color.White;

        var norm = current.Normalized();
        _windowDays.Value = norm.RenewalWindowDays;
        _handoff.Text = norm.HandoffFolder;
        _backup.Text = norm.BackupFolder;
        _retentionDays.Value = norm.BackupRetentionDays;
        _keepMin.Value = norm.BackupKeepMinPerTarget;
        _acmeClientPath.Text = norm.AcmeClientPath;
        _remoteServers.Text = norm.RemoteServers;
        _proxyUrl.Text = norm.OutboundProxyUrl;
        _proxyDefaultCreds.Checked = norm.UseDefaultProxyCredentials;
        _showWelcome.Checked = norm.ShowWelcomeOnStartup;
        _trayMonitor.Checked = norm.MinimizeToTrayMonitor;
        _orgName.Text = norm.OrganizationName;
        _reportFooter.Text = norm.ReportFooterText;
        _highContrast.Checked = norm.AccessibilityLargeHighContrast;

        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoScroll = true,
            ColumnCount = 2,
            RowCount = 23,
            Padding = new Padding(16, 12, 16, 12),
            BackColor = Color.White
        };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 280));
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

        var sectionIndex = 0;

        void AddIntro(string text)
        {
            var intro = new Label
            {
                Text = text,
                AutoSize = true,
                MaximumSize = new Size(800, 0),
                ForeColor = Color.FromArgb(51, 65, 85),
                Margin = new Padding(0, 0, 0, 10)
            };
            layout.Controls.Add(intro, 0, 0);
            layout.SetColumnSpan(intro, 2);
        }

        void AddSection(string title)
        {
            sectionIndex++;
            var heading = new Label
            {
                Text = $"{sectionIndex}. {title}",
                AutoSize = true,
                Font = new Font("Segoe UI", 10f, FontStyle.Bold),
                ForeColor = Color.FromArgb(15, 23, 42),
                Margin = new Padding(0, 12, 0, 4)
            };
            var row = layout.Controls.Count == 0 ? 0 : GetNextRow(layout);
            layout.Controls.Add(heading, 0, row);
            layout.SetColumnSpan(heading, 2);
        }

        void AddRow(string label, Control control, string help)
        {
            var row = GetNextRow(layout);
            layout.Controls.Add(
                new Label
                {
                    Text = label,
                    AutoSize = true,
                    Anchor = AnchorStyles.Left,
                    MaximumSize = new Size(270, 0),
                    Margin = new Padding(0, 6, 8, 4)
                },
                0, row);
            control.Anchor = AnchorStyles.Left | AnchorStyles.Right;
            control.Margin = new Padding(0, 4, 0, 4);
            layout.Controls.Add(control, 1, row);

            var helpLabel = new Label
            {
                Text = help,
                AutoSize = true,
                MaximumSize = new Size(530, 0),
                ForeColor = Color.FromArgb(100, 116, 139),
                Margin = new Padding(0, 0, 0, 6)
            };
            layout.Controls.Add(helpLabel, 1, row + 1);
            layout.RowCount = Math.Max(layout.RowCount, row + 2);
        }

        AddIntro("These settings control when MICRON reminds you to renew certificates, where it saves files and backups, and which other servers it checks. Click Save settings when you are done.");

        AddSection("When to remind you");
        AddRow("Remind me this many days before a certificate ends", _windowDays,
            "For example, enter 30 to start showing a reminder 30 days before the end date.");

        AddSection("Where MICRON saves files");
        AddRow("Folder for new certificate files", MakeFolderPicker(_handoff, "Choose the folder where new certificate files are saved"), 
            "Your renewal tool saves new .pfx certificate files here. MICRON reads them from this folder.");
        AddRow("Folder for backup copies", MakeFolderPicker(_backup, "Choose the folder where backup copies are saved"),
            "Before MICRON changes IIS, it saves a backup copy here so you can undo the change.");

        AddSection("How long to keep backup copies");
        AddRow("Delete backups older than this many days", _retentionDays,
            "Enter 0 to keep all backups, no matter how old they are.");
        AddRow("Always keep at least this many backups", _keepMin,
            "Old backups are removed first, but MICRON never keeps fewer than this number for each item.");

        AddSection("Your certificate renewal tool (optional)");
        AddRow("Program file for wacs.exe or Certify.exe", MakeExecutablePicker(_acmeClientPath),
            "MICRON only opens this tool. Set up your account and choose how to save new .pfx files inside the tool. Save the new files to the folder in step 2.");
        AddRow("Other servers to check (optional)", _remoteServers,
            "Type server names separated by commas. Leave this blank if you only use this computer.");

        AddSection("Network & Proxy (Optional)");
        var proxyPanel = new FlowLayoutPanel { FlowDirection = FlowDirection.TopDown, AutoSize = true, WrapContents = false };
        proxyPanel.Controls.Add(_proxyUrl);
        proxyPanel.Controls.Add(_proxyDefaultCreds);
        AddRow("Corporate proxy for MSRC & ACME", proxyPanel,
            "Leave URL blank to use Windows system proxy automatically. Used by IIS patch checks and Let's Encrypt ACME requests.");

        AddSection("Startup & Desktop Monitor");
        var uxPanel = new FlowLayoutPanel { FlowDirection = FlowDirection.TopDown, AutoSize = true, WrapContents = false };
        uxPanel.Controls.Add(_showWelcome);
        uxPanel.Controls.Add(_trayMonitor);
        uxPanel.Controls.Add(_highContrast);
        AddRow("Startup, tray & accessibility", uxPanel,
            "When minimized to tray, closing the window keeps expiry/patch monitoring active. High-contrast mode increases contrast and text legibility.");

        AddSection("PDF Report Branding (Optional)");
        AddRow("Organization name", _orgName, "Shown cleanly on the header of generated compliance PDF reports.");
        AddRow("Custom PDF footer", _reportFooter, "Optional classification or team contact text printed at the bottom of PDF pages.");

        var note = new Label
        {
            Text = $"Your settings are saved in: {AppSettingsService.DefaultSettingsPath}",
            AutoSize = true,
            MaximumSize = new Size(800, 0),
            ForeColor = Color.FromArgb(100, 116, 139),
            Margin = new Padding(0, 14, 0, 0)
        };
        var noteRow = GetNextRow(layout);
        layout.Controls.Add(note, 0, noteRow);
        layout.SetColumnSpan(note, 2);

        var ok = new Button { Text = "Save settings", DialogResult = DialogResult.OK };
        var cancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel };
        var reset = new Button { Text = "Reset to defaults" };
        var exportProfile = new Button { Text = "Export Profile…" };
        var importProfile = new Button { Text = "Import Profile…" };
        exportProfile.Click += (_, _) => ExportProfile();
        importProfile.Click += (_, _) => ImportProfile();
        GridHelper.StyleButton(exportProfile, minWidth: 125);
        GridHelper.StyleButton(importProfile, minWidth: 125);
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
            _proxyUrl.Text = def.OutboundProxyUrl;
            _proxyDefaultCreds.Checked = def.UseDefaultProxyCredentials;
            _showWelcome.Checked = def.ShowWelcomeOnStartup;
            _trayMonitor.Checked = def.MinimizeToTrayMonitor;
            _orgName.Text = def.OrganizationName;
            _reportFooter.Text = def.ReportFooterText;
            _highContrast.Checked = def.AccessibilityLargeHighContrast;
        };

        var buttons = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, ok, cancel, reset, exportProfile, importProfile);
        GridHelper.StylePrimaryButton(ok, minWidth: 120);

        Controls.Add(layout);
        Controls.Add(buttons);
        AcceptButton = ok;
        CancelButton = cancel;
    }

    private static int GetNextRow(TableLayoutPanel panel)
    {
        var lastRow = -1;
        foreach (Control control in panel.Controls)
        {
            var row = panel.GetRow(control);
            if (row > lastRow) lastRow = row;
        }
        return lastRow + 1;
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
        var browse = new Button { Text = "Choose folder…", Anchor = AnchorStyles.Right };
        GridHelper.StyleButton(browse, minWidth: 118);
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
        var browse = new Button { Text = "Choose program…", Anchor = AnchorStyles.Right };
        GridHelper.StyleButton(browse, minWidth: 132);
        browse.Click += (_, _) =>
        {
            using var dlg = new OpenFileDialog
            {
                Filter = "Renewal tool (wacs.exe or Certify.exe)|wacs.exe;Certify.exe|Program files (*.exe)|*.exe",
                Title = "Choose your certificate renewal tool (wacs.exe or Certify.exe)",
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
                RemoteServers = _remoteServers.Text.Trim(),
                OutboundProxyUrl = _proxyUrl.Text.Trim(),
                UseDefaultProxyCredentials = _proxyDefaultCreds.Checked,
                ShowWelcomeOnStartup = _showWelcome.Checked,
                MinimizeToTrayMonitor = _trayMonitor.Checked,
                OrganizationName = _orgName.Text.Trim(),
                ReportFooterText = _reportFooter.Text.Trim(),
                AccessibilityLargeHighContrast = _highContrast.Checked
            }).Normalized();
        }
        base.OnFormClosing(e);
    }

    private AppSettings BuildCurrentSettings() => (ResultSettings with
    {
        RenewalWindowDays = (int)_windowDays.Value,
        HandoffFolder = _handoff.Text.Trim(),
        BackupFolder = _backup.Text.Trim(),
        BackupRetentionDays = (int)_retentionDays.Value,
        BackupKeepMinPerTarget = (int)_keepMin.Value,
        AcmeClientPath = _acmeClientPath.Text.Trim(),
        RemoteServers = _remoteServers.Text.Trim(),
        OutboundProxyUrl = _proxyUrl.Text.Trim(),
        UseDefaultProxyCredentials = _proxyDefaultCreds.Checked,
        ShowWelcomeOnStartup = _showWelcome.Checked,
        MinimizeToTrayMonitor = _trayMonitor.Checked,
        OrganizationName = _orgName.Text.Trim(),
        ReportFooterText = _reportFooter.Text.Trim(),
        AccessibilityLargeHighContrast = _highContrast.Checked
    }).Normalized();

    private void ExportProfile()
    {
        using var sfd = new SaveFileDialog
        {
            Title = "Export Zero-Secret Server Profile",
            Filter = "Profile Bundle (*.zip)|*.zip",
            FileName = $"MICRO-ISS-Profile-{Environment.MachineName}-{DateTime.Now:yyyyMMdd}.zip"
        };
        if (sfd.ShowDialog(this) != DialogResult.OK) return;

        var (ok, msg) = AppSettingsService.ExportProfileBundle(sfd.FileName, BuildCurrentSettings());
        MessageBox.Show(this, msg, ok ? "Profile exported" : "Export failed", MessageBoxButtons.OK, ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
    }

    private void ImportProfile()
    {
        using var ofd = new OpenFileDialog
        {
            Title = "Import Zero-Secret Server Profile",
            Filter = "Profile Bundle (*.zip)|*.zip"
        };
        if (ofd.ShowDialog(this) != DialogResult.OK) return;

        var svc = new AppSettingsService();
        var (ok, imported, _, msg) = svc.ImportProfileBundle(ofd.FileName);
        if (ok && imported is not null)
        {
            _windowDays.Value = imported.RenewalWindowDays;
            _handoff.Text = imported.HandoffFolder;
            _backup.Text = imported.BackupFolder;
            _retentionDays.Value = imported.BackupRetentionDays;
            _keepMin.Value = imported.BackupKeepMinPerTarget;
            _acmeClientPath.Text = imported.AcmeClientPath;
            _remoteServers.Text = imported.RemoteServers;
            _proxyUrl.Text = imported.OutboundProxyUrl;
            _proxyDefaultCreds.Checked = imported.UseDefaultProxyCredentials;
            _showWelcome.Checked = imported.ShowWelcomeOnStartup;
            _trayMonitor.Checked = imported.MinimizeToTrayMonitor;
            _orgName.Text = imported.OrganizationName;
            _reportFooter.Text = imported.ReportFooterText;
            _highContrast.Checked = imported.AccessibilityLargeHighContrast;
            ResultSettings = imported;
        }
        MessageBox.Show(this, msg, ok ? "Profile imported" : "Import failed", MessageBoxButtons.OK, ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
    }
}
