using MicronIISSSLManager.Services;

namespace MicronIISSSLManager.UI;

/// <summary>
/// Pure C# setup dialog for automatic daily or weekly compliance &amp; CVE checks using Windows Task
/// Scheduler (<c>MICRO-ISS-Manager.exe --audit</c>), with optional webhook alerting.
/// </summary>
public sealed class ScheduledAuditDialog : Form
{
    private readonly ScheduledTaskService _service = new();
    private readonly bool _isAdmin;
    private readonly Label _status = new() { AutoSize = true, MaximumSize = new Size(560, 0) };
    private readonly RadioButton _daily = new() { Text = "Every day (recommended)", Checked = true, AutoSize = true };
    private readonly RadioButton _weekly = new() { Text = "Once a week", AutoSize = true };
    private readonly NumericUpDown _hour = new() { Minimum = 0, Maximum = 23, Value = 8, Width = 65 };
    private readonly NumericUpDown _minute = new() { Minimum = 0, Maximum = 59, Value = 0, Width = 65 };
    private readonly CheckBox _probeTls = new() { Text = "Test websites live (--tls)", Checked = true, AutoSize = true };
    private readonly CheckBox _tlsAudit = new() { Text = "Check TLS 1.0–1.3 cipher safety (--tls-audit)", Checked = false, AutoSize = true };
    private readonly CheckBox _renewAcme = new() { Text = "Auto-renew expiring Let's Encrypt certificates (--renew-acme)", Checked = false, AutoSize = true };
    private readonly CheckBox _renewHandoff = new() { Text = "Auto-install verified vendor .pfx files in Handoff folder (--renew-handoff)", Checked = false, AutoSize = true };
    private readonly CheckBox _failWarn = new() { Text = "Flag expiring certificates & warnings (--fail-on-warn)", Checked = true, AutoSize = true };
    private readonly CheckBox _webhookDigest = new() { Text = "Smart digest: notify only when new issues or score drop appear (--webhook-digest)", Checked = false, AutoSize = true };
    private readonly TextBox _webhook = new() { Width = 360, PlaceholderText = "Optional Teams/Slack/HTTP webhook URL (https://...)" };
    private readonly Button _testWebhookBtn = new() { Text = "Send Test Alert" };
    private readonly TextBox _pdfArchiveDir = new() { Width = 290, PlaceholderText = @"Optional folder to auto-save daily PDFs (e.g. C:\Reports)" };
    private readonly NumericUpDown _pdfKeepDays = new() { Minimum = 1, Maximum = 3650, Value = 30, Width = 62 };

    public ScheduledAuditDialog(bool isAdministrator)
    {
        _isAdmin = isAdministrator;

        Text = "Automatic Daily Audits & Alerts";
        GridHelper.ApplyAppIcon(this);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        StartPosition = FormStartPosition.CenterParent;
        AutoSize = true;
        AutoSizeMode = AutoSizeMode.GrowAndShrink;
        Padding = new Padding(14);
        BackColor = Color.White;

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
            MaximumSize = new Size(580, 0),
            Margin = new Padding(0, 0, 0, 10),
            Text = "Let MICRO automatically check your websites, expiring certificates, and IIS security patches in the background—without touching PowerShell."
        };
        layout.Controls.Add(intro, 0, 0);
        layout.SetColumnSpan(intro, 2);

        var statusBanner = GridHelper.CreateBanner(_status, shaded: true);
        layout.Controls.Add(statusBanner, 0, 1);
        layout.SetColumnSpan(statusBanner, 2);

        var freqPanel = new FlowLayoutPanel { AutoSize = true, WrapContents = false };
        freqPanel.Controls.Add(_daily);
        freqPanel.Controls.Add(_weekly);
        AddRow(layout, 2, "How often:", freqPanel);

        var timePanel = new FlowLayoutPanel { AutoSize = true, WrapContents = false };
        timePanel.Controls.Add(_hour);
        timePanel.Controls.Add(new Label { Text = ":", AutoSize = true, Margin = new Padding(2, 6, 2, 0) });
        timePanel.Controls.Add(_minute);
        timePanel.Controls.Add(new Label { Text = "(24-hour clock)", AutoSize = true, ForeColor = Color.FromArgb(100, 116, 139), Margin = new Padding(8, 6, 0, 0) });
        AddRow(layout, 3, "Run at time:", timePanel);

        var optsPanel = new FlowLayoutPanel { FlowDirection = FlowDirection.TopDown, AutoSize = true, WrapContents = false };
        optsPanel.Controls.Add(_probeTls);
        optsPanel.Controls.Add(_tlsAudit);
        optsPanel.Controls.Add(_renewAcme);
        optsPanel.Controls.Add(_renewHandoff);
        optsPanel.Controls.Add(_failWarn);
        optsPanel.Controls.Add(_webhookDigest);
        AddRow(layout, 4, "What to check:", optsPanel);

        GridHelper.StyleButton(_testWebhookBtn, minWidth: 115);
        _testWebhookBtn.Click += async (_, _) => await TestWebhookAsync();
        var webhookRow = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0) };
        webhookRow.Controls.Add(_webhook);
        webhookRow.Controls.Add(_testWebhookBtn);
        AddRow(layout, 5, "Alert URL:", webhookRow);

        var browsePdfDir = new Button { Text = "Browse…" };
        GridHelper.StyleButton(browsePdfDir, minWidth: 85);
        browsePdfDir.Click += (_, _) =>
        {
            using var fbd = new FolderBrowserDialog { Description = "Choose folder for daily PDF audit reports" };
            if (fbd.ShowDialog(this) == DialogResult.OK)
                _pdfArchiveDir.Text = fbd.SelectedPath;
        };
        var pdfRow = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0) };
        pdfRow.Controls.Add(_pdfArchiveDir);
        pdfRow.Controls.Add(browsePdfDir);
        pdfRow.Controls.Add(new Label { Text = "Keep days:", AutoSize = true, Margin = new Padding(8, 6, 4, 0) });
        pdfRow.Controls.Add(_pdfKeepDays);
        AddRow(layout, 6, "Daily PDF archive:", pdfRow);

        var saveBtn = new Button { Text = "Turn On / Update Schedule", Enabled = _isAdmin };
        var removeBtn = new Button { Text = "Turn Off Schedule", Enabled = _isAdmin };
        var closeBtn = new Button { Text = "Close", DialogResult = DialogResult.Cancel };
        GridHelper.StylePrimaryButton(saveBtn, minWidth: 185);
        GridHelper.StyleDangerButton(removeBtn, minWidth: 145);

        saveBtn.Click += (_, _) => OnSave();
        removeBtn.Click += (_, _) => OnRemove();

        var bottom = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, closeBtn, saveBtn, removeBtn);
        layout.Controls.Add(bottom, 0, 7);
        layout.SetColumnSpan(bottom, 2);

        Controls.Add(layout);
        CancelButton = closeBtn;
        RefreshStatus();
    }

    private void RefreshStatus()
    {
        var current = _service.Inspect();
        if (!string.IsNullOrEmpty(current.Error))
        {
            _status.Text = $"Could not read Task Scheduler: {current.Error}";
            return;
        }

        _status.Text = current.Exists
            ? $"Scheduled task '{ScheduledTaskService.DefaultTaskName}' is {(current.Enabled ? "ON" : "DISABLED")}. Next run: {current.NextRunDisplay} • Last run: {current.LastRunDisplay}."
            : "Automatic daily checks are currently OFF." + (_isAdmin ? "" : " Restart as administrator to turn them on.");

        if (current.Exists)
        {
            _daily.Checked = current.IsDaily;
            _weekly.Checked = !current.IsDaily;
            _hour.Value = Math.Clamp(current.Hour, 0, 23);
            _minute.Value = Math.Clamp(current.Minute, 0, 59);

            var parsed = ScheduledTaskService.ParseAuditArguments(current.ArgumentsDisplay);
            _probeTls.Checked = parsed.IncludeTlsProbe;
            _tlsAudit.Checked = parsed.IncludeTlsAudit;
            _renewAcme.Checked = parsed.AutoRenewAcme;
            _renewHandoff.Checked = parsed.AutoRenewHandoff;
            _failWarn.Checked = parsed.FailOnWarning;
            _webhookDigest.Checked = parsed.WebhookDigestOnly;
            _webhook.Text = parsed.WebhookUrl;
            _pdfArchiveDir.Text = parsed.ExportPdfDirectory;
            _pdfKeepDays.Value = Math.Clamp(parsed.ExportKeepDays, 1, 3650);
        }
    }

    private async Task TestWebhookAsync()
    {
        var url = _webhook.Text.Trim();
        if (!Uri.TryCreate(url, UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            MessageBox.Show(this, "Enter a valid http:// or https:// webhook URL first.", "Webhook URL needed", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        _testWebhookBtn.Enabled = false;
        try
        {
            var payload = CliAuditRunner.BuildWebhookPayload(Environment.MachineName, 0, 1, 0, 0,
                [new Models.HealthFinding { Severity = "Warning", Category = "Test Alert", Target = Environment.MachineName, Message = $"Sample webhook alert from {AppInfo.ProductName}." }]);
            var ok = await CliAuditRunner.PostWebhookAsync(url, payload);
            MessageBox.Show(
                this,
                ok ? "Test alert accepted cleanly by the webhook endpoint." : "Webhook endpoint did not accept the test alert (check URL, firewall, or proxy).",
                ok ? "Test alert sent" : "Test alert failed",
                MessageBoxButtons.OK,
                ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        }
        finally
        {
            if (!IsDisposed)
                _testWebhookBtn.Enabled = true;
        }
    }

    private void OnSave()
    {
        var config = new ScheduledAuditConfig(
            Enabled: true,
            Daily: _daily.Checked,
            Hour: (int)_hour.Value,
            Minute: (int)_minute.Value,
            IncludeTlsProbe: _probeTls.Checked,
            IncludeTlsAudit: _tlsAudit.Checked,
            FailOnWarning: _failWarn.Checked,
            WebhookUrl: _webhook.Text,
            AutoRenewAcme: _renewAcme.Checked,
            ExportPdfDirectory: _pdfArchiveDir.Text.Trim(),
            ExportKeepDays: (int)_pdfKeepDays.Value,
            AutoRenewHandoff: _renewHandoff.Checked,
            WebhookDigestOnly: _webhookDigest.Checked);

        var (ok, err) = _service.Save(config);
        if (!ok)
        {
            MessageBox.Show(this, err, "Could not schedule audit", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        RefreshStatus();
        MessageBox.Show(this, "Automatic background audit schedule saved.", "Schedule saved", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    private void OnRemove()
    {
        var (ok, err) = _service.Remove();
        if (!ok)
        {
            MessageBox.Show(this, err, "Could not remove schedule", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        RefreshStatus();
        MessageBox.Show(this, "Automatic background audit schedule turned off.", "Schedule removed", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    private static void AddRow(TableLayoutPanel panel, int row, string label, Control ctrl)
    {
        panel.Controls.Add(new Label { Text = label, AutoSize = true, Anchor = AnchorStyles.Left, Margin = new Padding(0, 8, 10, 4) }, 0, row);
        panel.Controls.Add(ctrl, 1, row);
    }
}
