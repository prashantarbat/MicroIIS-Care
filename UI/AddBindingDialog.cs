using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;

namespace MicronIISSSLManager.UI;

/// <summary>
/// Asks for one new IIS binding: site, HTTP or HTTPS, IP address, port and optional host name.
/// It shows what will be written and only returns a preview after the operator confirms.
/// </summary>
public sealed class AddBindingDialog : Form
{
    private readonly SiteBindingService _service = new();
    private readonly ComboBox _site = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 340 };
    private readonly ComboBox _protocol = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 100 };
    private readonly TextBox _ipAddress = new() { Text = "*", Width = 180 };
    private readonly NumericUpDown _port = new() { Minimum = 1, Maximum = 65535, Value = 80, Width = 100 };
    private readonly TextBox _hostName = new() { Width = 340, PlaceholderText = "e.g. shop.example.com" };
    private readonly CheckBox _addRedirectAndHsts = new()
    {
        Text = "Also send plain HTTP visitors to HTTPS automatically + enable HSTS (recommended)",
        Checked = false,
        AutoSize = true
    };
    private readonly RadioButton _nextStepCertWizard = new()
    {
        Text = "Right after adding, open 3-step Certificate Wizard (.pfx or test cert)",
        Checked = true,
        AutoSize = true
    };
    private readonly RadioButton _nextStepAcme = new()
    {
        Text = "Right after adding, get a free public Let's Encrypt certificate (ACME)",
        Checked = false,
        AutoSize = true
    };
    private readonly RadioButton _nextStepNone = new()
    {
        Text = "Just add the address (attach certificate later)",
        Checked = false,
        AutoSize = true
    };
    private readonly Label _state = new();

    /// <summary>The checked binding to add. It is set only when the operator confirms.</summary>
    public BindingChangePreview? Preview { get; private set; }
    public bool ApplyHttpsRedirectAndHsts => SelectedProtocol == "https" && _addRedirectAndHsts.Checked;
    public bool LaunchCertificateWizard => SelectedProtocol == "https" && _nextStepCertWizard.Checked;
    public bool LaunchAcmeWizard => SelectedProtocol == "https" && _nextStepAcme.Checked;

    public AddBindingDialog(IReadOnlyList<string> siteNames, string defaultSite, string defaultHost = "")
    {
        Text = "Add a website address (binding)";
        GridHelper.ApplyAppIcon(this);
        Width = 620;
        Height = 520;
        MinimumSize = new Size(540, 440);
        StartPosition = FormStartPosition.CenterParent;

        _state.Text = "A binding tells IIS which web address and port this website uses. Fill in the fields below in order. Nothing is saved until you click 'Review and add…' and say yes.";
        var banner = GridHelper.CreateBanner(_state, shaded: true);

        _protocol.Items.AddRange(["https", "http"]);
        _protocol.SelectedIndex = 0;
        _port.Value = 443;
        _protocol.SelectedIndexChanged += (_, _) =>
        {
            var isHttps = SelectedProtocol == "https";
            _port.Value = isHttps ? 443 : 80;
            _addRedirectAndHsts.Enabled = isHttps;
            _nextStepCertWizard.Enabled = isHttps;
            _nextStepAcme.Enabled = isHttps;
            _nextStepNone.Enabled = isHttps;
        };

        if (!string.IsNullOrWhiteSpace(defaultHost))
            _hostName.Text = defaultHost.Trim();

        _site.Items.AddRange(siteNames.ToArray());
        if (defaultSite.Length > 0 && siteNames.Contains(defaultSite, StringComparer.OrdinalIgnoreCase))
            _site.SelectedItem = siteNames.First(n => string.Equals(n, defaultSite, StringComparison.OrdinalIgnoreCase));
        else if (_site.Items.Count > 0)
            _site.SelectedIndex = 0;

        var fields = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 2,
            RowCount = 7,
            Padding = new Padding(12, 10, 12, 6)
        };
        fields.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        fields.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

        AddRow(fields, 0, "1. Website:", _site);
        AddRow(fields, 1, "2. Type of connection:", _protocol);
        AddRow(fields, 2, "3. IP address (usually * for all):", _ipAddress);
        AddRow(fields, 3, "4. Port (443 for https, 80 for http):", _port);
        AddRow(fields, 4, "5. Web address (for example shop.example.com):", _hostName);

        fields.Controls.Add(_addRedirectAndHsts, 1, 5);
        var nextPanel = new FlowLayoutPanel { FlowDirection = FlowDirection.TopDown, AutoSize = true, WrapContents = false, Margin = new Padding(0, 4, 0, 0) };
        nextPanel.Controls.Add(_nextStepCertWizard);
        nextPanel.Controls.Add(_nextStepAcme);
        nextPanel.Controls.Add(_nextStepNone);
        fields.Controls.Add(nextPanel, 1, 6);

        var cancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel };
        var add = new Button { Text = "Review and add…" };
        add.Click += (_, _) => Review();
        var bottom = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, cancel, add);
        GridHelper.StylePrimaryButton(add, minWidth: 140);

        Controls.Add(fields);
        Controls.Add(banner);
        Controls.Add(bottom);
        CancelButton = cancel;
        AcceptButton = add;
    }

    private string SelectedProtocol =>
        (_protocol.SelectedItem as string ?? "http").Trim().ToLowerInvariant();

    private void Review()
    {
        var siteName = _site.SelectedItem as string ?? "";
        if (siteName.Length == 0)
        {
            _state.Text = "Pick a website first.";
            return;
        }

        BindingChangePreview preview;
        try
        {
            preview = _service.InspectCreate(siteName, SelectedProtocol, _ipAddress.Text, (int)_port.Value, _hostName.Text);
        }
        catch (Exception ex)
        {
            _state.Text = "MICRON could not check this address: " + ex.Message;
            return;
        }

        if (!preview.Ok)
        {
            _state.Text = preview.Error;
            return;
        }

        _state.Text = preview.Summary;

        if (MessageBox.Show(
                this,
                $"Please check this new website address:{Environment.NewLine}{Environment.NewLine}{preview.Summary}{Environment.NewLine}{Environment.NewLine}Add it now?",
                "Add website address",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question,
                MessageBoxDefaultButton.Button2) != DialogResult.Yes)
        {
            return;
        }

        Preview = preview;
        DialogResult = DialogResult.OK;
        Close();
    }

    private static void AddRow(TableLayoutPanel panel, int row, string caption, Control control)
    {
        panel.Controls.Add(new Label
        {
            Text = caption,
            AutoSize = true,
            Anchor = AnchorStyles.Left,
            Margin = new Padding(0, 8, 10, 4)
        }, 0, row);

        control.Anchor = AnchorStyles.Left | AnchorStyles.Right;
        control.Margin = new Padding(0, 4, 0, 4);
        panel.Controls.Add(control, 1, row);
    }
}
