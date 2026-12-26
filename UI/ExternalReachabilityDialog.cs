using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;

namespace MicronIISSSLManager.UI;

/// <summary>
/// Plain-language diagnostic testing DNS resolution, Windows Firewall inbound TCP access, and live
/// TLS handshake on the externally resolved IP for any selected website.
/// </summary>
public sealed class ExternalReachabilityDialog : Form
{
    private readonly ExternalReachabilityService _service = new();
    private readonly ComboBox _sitePicker = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 380 };
    private readonly Button _runBtn = new() { Text = "Check Now" };
    private readonly Label _dnsLabel = new() { AutoSize = true, MaximumSize = new Size(640, 0) };
    private readonly Label _fwLabel = new() { AutoSize = true, MaximumSize = new Size(640, 0) };
    private readonly Label _tlsLabel = new() { AutoSize = true, MaximumSize = new Size(640, 0) };
    private readonly Label _caaLabel = new() { AutoSize = true, MaximumSize = new Size(640, 0) };
    private readonly Label _ocspLabel = new() { AutoSize = true, MaximumSize = new Size(640, 0) };
    private readonly IReadOnlyList<BindingRecord> _bindings;

    public ExternalReachabilityDialog(IReadOnlyList<BindingRecord> bindings, BindingRecord? initial = null)
    {
        _bindings = bindings;
        Text = "External Website Check (DNS, Firewall & Public TLS)";
        GridHelper.ApplyAppIcon(this);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        StartPosition = FormStartPosition.CenterParent;
        AutoSize = true;
        AutoSizeMode = AutoSizeMode.GrowAndShrink;
        Padding = new Padding(16);
        BackColor = Color.White;

        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1
        };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

        layout.Controls.Add(new Label
        {
            AutoSize = true,
            MaximumSize = new Size(660, 0),
            Margin = new Padding(0, 0, 0, 10),
            Text = "Checks why outside visitors might still see warnings even when IIS looks right locally: DNS IP resolution, Windows Firewall port access, and the certificate served at the DNS IP."
        }, 0, 0);

        foreach (var b in _bindings)
            _sitePicker.Items.Add($"{b.SiteName} — {b.DisplayHost}:{b.Port}");
        if (initial is not null)
        {
            var idx = _bindings.ToList().FindIndex(b =>
                string.Equals(b.SiteName, initial.SiteName, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(b.BindingInformation, initial.BindingInformation, StringComparison.OrdinalIgnoreCase));
            if (idx >= 0) _sitePicker.SelectedIndex = idx;
        }
        else if (_sitePicker.Items.Count > 0)
        {
            _sitePicker.SelectedIndex = 0;
        }

        GridHelper.StylePrimaryButton(_runBtn, minWidth: 120);
        _runBtn.Enabled = _bindings.Count > 0;
        _runBtn.Click += async (_, _) => await RunCheckAsync();

        var pickerRow = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0, 0, 0, 12) };
        pickerRow.Controls.Add(_sitePicker);
        pickerRow.Controls.Add(_runBtn);
        layout.Controls.Add(pickerRow, 0, 1);

        _dnsLabel.Text = "1. DNS check: Waiting to run.";
        _fwLabel.Text = "2. Windows Firewall check: Waiting to run.";
        _tlsLabel.Text = "3. External TLS handshake: Waiting to run.";
        _caaLabel.Text = "4. DNS CAA (Let's Encrypt check): Waiting to run.";
        _ocspLabel.Text = "5. OCSP Stapling status: Waiting to run.";
        _dnsLabel.Margin = new Padding(0, 4, 0, 6);
        _fwLabel.Margin = new Padding(0, 4, 0, 6);
        _tlsLabel.Margin = new Padding(0, 4, 0, 6);
        _caaLabel.Margin = new Padding(0, 4, 0, 6);
        _ocspLabel.Margin = new Padding(0, 4, 0, 12);

        layout.Controls.Add(_dnsLabel, 0, 2);
        layout.Controls.Add(_fwLabel, 0, 3);
        layout.Controls.Add(_tlsLabel, 0, 4);
        layout.Controls.Add(_caaLabel, 0, 5);
        layout.Controls.Add(_ocspLabel, 0, 6);

        var closeBtn = new Button { Text = "Close", DialogResult = DialogResult.Cancel };
        var bottom = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, closeBtn);
        layout.Controls.Add(bottom, 0, 7);

        Controls.Add(layout);
        CancelButton = closeBtn;
    }

    private async Task RunCheckAsync()
    {
        if (_sitePicker.SelectedIndex < 0 || _sitePicker.SelectedIndex >= _bindings.Count)
            return;

        var target = _bindings[_sitePicker.SelectedIndex];
        _runBtn.Enabled = false;
        _dnsLabel.Text = "1. Checking DNS…";
        _fwLabel.Text = "2. Checking Windows Firewall…";
        _tlsLabel.Text = "3. Testing external TLS connection…";

        try
        {
            var report = await _service.CheckAsync(target);
            if (IsDisposed) return;

            _dnsLabel.Text = $"1. DNS: {report.DnsStatus}";
            _fwLabel.Text = $"2. Firewall: {report.FirewallStatus}";
            _tlsLabel.Text = $"3. External TLS: {report.ExternalTlsStatus}";
            _caaLabel.Text = $"4. DNS CAA: {report.CaaStatus}";
            _ocspLabel.Text = $"5. OCSP Stapling: {report.OcspStaplingStatus}";
        }
        finally
        {
            if (!IsDisposed)
                _runBtn.Enabled = _bindings.Count > 0;
        }
    }
}
