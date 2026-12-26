using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;

namespace MicronIISSSLManager.UI;

/// <summary>
/// Built-in pure C# RFC 8555 ACME v2 requester and managed renewal viewer supporting Let's Encrypt
/// Staging/Production, custom enterprise directories with External Account Binding (EAB), HTTP-01
/// port-80 pre-flight testing, and guided DNS-01 wildcard validation.
/// </summary>
public sealed class AcmeCertificateDialog : Form
{
    private sealed class TargetSiteChoice
    {
        public required string Label { get; init; }
        public required string HostName { get; init; }
        public required string PhysicalPath { get; init; }
        public BindingRecord? Binding { get; init; }
        public override string ToString() => Label;
    }

    private sealed class ManagedRow
    {
        public string Site { get; init; } = "";
        public string Domains { get; init; } = "";
        public string Server { get; init; } = "";
        public string Mode { get; init; } = "";
        public string Expires { get; init; } = "";
        public string Thumbprint { get; init; } = "";
        [System.ComponentModel.Browsable(false)]
        public required AcmeManagedEntry Entry { get; init; }
    }

    private readonly IisService _iis;
    private readonly TlsProbeService _tlsProbe;
    private readonly BackupService _backup;
    private readonly IReadOnlyList<BindingRecord> _bindings;
    private readonly bool _isAdmin;
    private readonly Action<string, string, string, bool, string>? _recordJournal;

    // Request tab controls
    private readonly ComboBox _sitePicker = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 470 };
    private readonly TextBox _domainsBox = new() { PlaceholderText = "e.g. app.example.com, www.example.com (or *.example.com with DNS-01)" };
    private readonly TextBox _siteRootBox = new() { PlaceholderText = @"C:\inetpub\wwwroot" };
    private readonly TextBox _emailBox = new() { PlaceholderText = "admin@example.com (optional — used for expiry alerts)" };
    private readonly RadioButton _stagingRadio = new()
    {
        Text = "Test first (Let's Encrypt Staging — safe, no rate limits; creates a test-trusted cert)",
        Checked = true,
        AutoSize = true
    };
    private readonly RadioButton _productionRadio = new()
    {
        Text = "Real trusted certificate (Let's Encrypt Production — trusted by all browsers)",
        AutoSize = true
    };
    private readonly CheckBox _attachBindingCheckbox = new()
    {
        Text = "Automatically attach the new certificate to the selected HTTPS binding and test TLS",
        Checked = true,
        AutoSize = true
    };
    private readonly CheckBox _advancedToggle = new()
    {
        Text = "Show Enterprise / Wildcard options (Custom ACME Server, EAB, DNS-01)",
        AutoSize = true
    };
    private readonly Panel _advancedPanel = new()
    {
        Dock = DockStyle.Top,
        AutoSize = true,
        AutoSizeMode = AutoSizeMode.GrowAndShrink,
        Visible = false,
        BackColor = Color.FromArgb(248, 250, 252),
        Padding = new Padding(10, 8, 10, 8)
    };
    private readonly TextBox _customDirBox = new() { PlaceholderText = "Optional custom ACME v2 directory URL (https://...)" };
    private readonly TextBox _eabKidBox = new() { PlaceholderText = "Optional EAB Key ID" };
    private readonly TextBox _eabHmacBox = new() { PlaceholderText = "Optional EAB HMAC Key (base64url)", UseSystemPasswordChar = true };
    private readonly CheckBox _dns01Checkbox = new()
    {
        Text = "Use DNS-01 TXT validation instead of HTTP port 80 (required for *.wildcard certificates)",
        AutoSize = true
    };
    private readonly ComboBox _dnsProviderCombo = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 260, Enabled = false };
    private readonly TextBox _dnsTargetBox = new() { PlaceholderText = "Cloudflare Zone ID or Webhook URL (https://...)", Enabled = false };
    private readonly TextBox _dnsTokenBox = new() { PlaceholderText = "API / Bearer token (stored encrypted with Windows DPAPI)", UseSystemPasswordChar = true, Enabled = false };
    private readonly ProgressBar _progressBar = new()
    {
        Style = ProgressBarStyle.Marquee,
        MarqueeAnimationSpeed = 24,
        Height = 14,
        Dock = DockStyle.Top,
        Visible = false
    };
    private readonly TextBox _logBox = new()
    {
        Multiline = true,
        ReadOnly = true,
        ScrollBars = ScrollBars.Vertical,
        Dock = DockStyle.Fill,
        Font = new Font("Consolas", 9.5f),
        BackColor = Color.FromArgb(248, 250, 252)
    };
    private readonly Button _testPort80Btn = new() { Text = "Test Port 80" };
    private readonly Button _issueBtn = new() { Text = "Get Free Certificate Now" };
    private readonly Button _cancelReqBtn = new() { Text = "Cancel Request", Enabled = false };

    // Managed renewals tab controls
    private readonly DataGridView _managedGrid = new();
    private readonly Label _managedSummary = new() { AutoSize = true };
    private readonly Button _renewDueBtn = new() { Text = "Renew Due Now" };
    private readonly Button _switchProdBtn = new() { Text = "Switch Staging \u2192 Production" };
    private readonly Button _removeManagedBtn = new() { Text = "Remove Schedule" };
    private readonly Button _updateEmailBtn = new() { Text = "Update Alert Email…" };
    private readonly Button _resetKeyBtn = new() { Text = "Reset Local Account Key…" };

    private readonly Button _closeBtn = new() { Text = "Close", DialogResult = DialogResult.Cancel };
    private CancellationTokenSource? _cts;
    private bool _busy;

    public bool AnyChangeApplied { get; private set; }
    public string IssuedThumbprint { get; private set; } = "";

    public AcmeCertificateDialog(
        IisService iis,
        TlsProbeService tlsProbe,
        BackupService backup,
        IReadOnlyList<BindingRecord> bindings,
        IReadOnlyList<PlainHttpBinding> plainHttpBindings,
        bool isAdministrator,
        Action<string, string, string, bool, string>? recordJournal = null,
        BindingRecord? preselectedBinding = null)
    {
        _iis = iis;
        _tlsProbe = tlsProbe;
        _backup = backup;
        _bindings = bindings;
        _isAdmin = isAdministrator;
        _recordJournal = recordJournal;

        Text = "Get a Free Public Certificate (Let's Encrypt / ACME)";
        GridHelper.ApplyAppIcon(this);
        Width = 820;
        Height = 720;
        MinimumSize = new Size(680, 580);
        StartPosition = FormStartPosition.CenterParent;
        BackColor = Color.White;

        var header = GridHelper.CreatePageHeader(
            "Get a free public certificate (ACME v2)",
            "Request browser-trusted Let's Encrypt or enterprise ACME certificates in pure C#, test port 80 first, and manage auto-renewals.");

        var tabs = new TabControl { Dock = DockStyle.Fill };
        var requestTab = new TabPage("Request Certificate") { BackColor = Color.White };
        var managedTab = new TabPage("Managed Auto-Renewals") { BackColor = Color.White, Padding = new Padding(8) };

        BuildRequestTab(requestTab, bindings, plainHttpBindings, preselectedBinding);
        BuildManagedTab(managedTab);
        tabs.TabPages.Add(requestTab);
        tabs.TabPages.Add(managedTab);

        _issueBtn.Click += async (_, _) => await StartIssuanceAsync();
        _cancelReqBtn.Click += (_, _) => _cts?.Cancel();
        GridHelper.StylePrimaryButton(_issueBtn, minWidth: 195);
        GridHelper.StyleButton(_cancelReqBtn, minWidth: 120);
        GridHelper.StyleButton(_closeBtn, minWidth: 92);

        var bottom = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, _issueBtn, _cancelReqBtn, _closeBtn);

        Controls.Add(tabs);
        Controls.Add(header);
        Controls.Add(bottom);
        CancelButton = _closeBtn;

        if (_sitePicker.Items.Count > 0)
            OnSitePicked();
        ReloadManagedGrid();
    }

    private void BuildRequestTab(
        TabPage tab,
        IReadOnlyList<BindingRecord> bindings,
        IReadOnlyList<PlainHttpBinding> plainHttpBindings,
        BindingRecord? preselectedBinding)
    {
        var form = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 2,
            Padding = new Padding(14, 8, 14, 6),
            BackColor = Color.White
        };
        form.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 165));
        form.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

        PopulateChoices(bindings, plainHttpBindings, preselectedBinding);
        _sitePicker.SelectedIndexChanged += (_, _) => OnSitePicked();

        var browseFolderBtn = new Button { Text = "Browse…", AutoSize = true };
        GridHelper.StyleButton(browseFolderBtn, minWidth: 82);
        browseFolderBtn.Click += (_, _) => BrowseSiteFolder();

        GridHelper.StyleButton(_testPort80Btn, minWidth: 105);
        _testPort80Btn.Click += async (_, _) => await RunPort80TestAsync();

        var rootRow = new TableLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, ColumnCount = 3, Margin = new Padding(0) };
        rootRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        rootRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        rootRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        _siteRootBox.Dock = DockStyle.Fill;
        rootRow.Controls.Add(_siteRootBox, 0, 0);
        rootRow.Controls.Add(browseFolderBtn, 1, 0);
        rootRow.Controls.Add(_testPort80Btn, 2, 0);

        _domainsBox.Dock = DockStyle.Fill;
        _emailBox.Dock = DockStyle.Fill;

        var serverModePanel = new FlowLayoutPanel { FlowDirection = FlowDirection.TopDown, AutoSize = true, WrapContents = false, Margin = new Padding(0) };
        serverModePanel.Controls.Add(_stagingRadio);
        serverModePanel.Controls.Add(_productionRadio);

        form.Controls.Add(MakeFieldLabel("Website / preset:"), 0, 0);
        form.Controls.Add(_sitePicker, 1, 0);
        form.Controls.Add(MakeFieldLabel("Domain name(s):"), 0, 1);
        form.Controls.Add(_domainsBox, 1, 1);
        form.Controls.Add(MakeFieldLabel("Website disk folder:"), 0, 2);
        form.Controls.Add(rootRow, 1, 2);
        form.Controls.Add(MakeFieldLabel("Alert email (optional):"), 0, 3);
        form.Controls.Add(_emailBox, 1, 3);
        form.Controls.Add(MakeFieldLabel("Certificate server:"), 0, 4);
        form.Controls.Add(serverModePanel, 1, 4);
        form.Controls.Add(_attachBindingCheckbox, 1, 5);
        form.Controls.Add(_advancedToggle, 1, 6);

        if (!_isAdmin)
        {
            _attachBindingCheckbox.Checked = false;
            _attachBindingCheckbox.Enabled = false;
            _attachBindingCheckbox.Text += " (Run as Administrator to install to LocalMachine and bind IIS)";
        }

        _advancedToggle.CheckedChanged += (_, _) => _advancedPanel.Visible = _advancedToggle.Checked;

        var advGrid = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 2
        };
        advGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 165));
        advGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        _customDirBox.Dock = DockStyle.Fill;
        _eabKidBox.Dock = DockStyle.Fill;
        _eabHmacBox.Dock = DockStyle.Fill;
        _dnsTargetBox.Dock = DockStyle.Fill;
        _dnsTokenBox.Dock = DockStyle.Fill;
        _dnsProviderCombo.Items.AddRange(["Manual TXT Prompt", "Cloudflare DNS API v4", "Custom DNS Webhook (POST JSON)"]);
        _dnsProviderCombo.SelectedIndex = 0;
        advGrid.Controls.Add(MakeFieldLabel("Custom Directory URL:"), 0, 0);
        advGrid.Controls.Add(_customDirBox, 1, 0);
        advGrid.Controls.Add(MakeFieldLabel("EAB Key ID:"), 0, 1);
        advGrid.Controls.Add(_eabKidBox, 1, 1);
        advGrid.Controls.Add(MakeFieldLabel("EAB HMAC Key:"), 0, 2);
        advGrid.Controls.Add(_eabHmacBox, 1, 2);
        advGrid.Controls.Add(_dns01Checkbox, 1, 3);
        advGrid.Controls.Add(MakeFieldLabel("DNS-01 Provider:"), 0, 4);
        advGrid.Controls.Add(_dnsProviderCombo, 1, 4);
        advGrid.Controls.Add(MakeFieldLabel("Zone ID / Webhook:"), 0, 5);
        advGrid.Controls.Add(_dnsTargetBox, 1, 5);
        advGrid.Controls.Add(MakeFieldLabel("DNS API Token:"), 0, 6);
        advGrid.Controls.Add(_dnsTokenBox, 1, 6);

        void SyncDnsInputs()
        {
            var dnsOn = _dns01Checkbox.Checked;
            _testPort80Btn.Enabled = !dnsOn;
            _dnsProviderCombo.Enabled = dnsOn;
            var autoDns = dnsOn && _dnsProviderCombo.SelectedIndex > 0;
            _dnsTargetBox.Enabled = autoDns;
            _dnsTokenBox.Enabled = autoDns;
        }
        _dns01Checkbox.CheckedChanged += (_, _) => SyncDnsInputs();
        _dnsProviderCombo.SelectedIndexChanged += (_, _) => SyncDnsInputs();
        _advancedPanel.Controls.Add(advGrid);

        var noteBanner = new Label
        {
            Text = "Tip: Use 'Test Port 80' to confirm /.well-known/acme-challenge/ is reachable over HTTP before requesting, or enable DNS-01 for *.wildcard certificates.",
            Dock = DockStyle.Top,
            AutoSize = true,
            MaximumSize = new Size(760, 0),
            Padding = new Padding(14, 6, 14, 6),
            ForeColor = Color.FromArgb(146, 64, 14),
            BackColor = Color.FromArgb(255, 251, 235)
        };

        var logHost = new Panel { Dock = DockStyle.Fill, Padding = new Padding(14, 6, 14, 8) };
        logHost.Controls.Add(_logBox);
        logHost.Controls.Add(_progressBar);

        tab.Controls.Add(logHost);
        tab.Controls.Add(noteBanner);
        tab.Controls.Add(_advancedPanel);
        tab.Controls.Add(form);
    }

    private void BuildManagedTab(TabPage tab)
    {
        var banner = GridHelper.CreateBanner(_managedSummary, shaded: true);
        GridHelper.StylePrimaryButton(_renewDueBtn, minWidth: 135);
        GridHelper.StyleButton(_switchProdBtn, minWidth: 195);
        GridHelper.StyleButton(_updateEmailBtn, minWidth: 155);
        GridHelper.StyleButton(_resetKeyBtn, minWidth: 175);
        GridHelper.StyleDangerButton(_removeManagedBtn, minWidth: 135);

        _renewDueBtn.Enabled = _isAdmin;
        _renewDueBtn.Click += async (_, _) => await RenewDueManagedAsync();
        _switchProdBtn.Click += (_, _) => SwitchSelectedToProduction();
        _updateEmailBtn.Click += (_, _) => UpdateAllManagedEmail();
        _resetKeyBtn.Click += (_, _) => ResetAccountKeyUi();
        _removeManagedBtn.Click += (_, _) => RemoveSelectedManaged();

        var bar = GridHelper.CreateActionFlowBar(
            DockStyle.Top,
            FlowDirection.LeftToRight,
            _renewDueBtn,
            _switchProdBtn,
            _updateEmailBtn,
            _resetKeyBtn,
            _removeManagedBtn);

        GridHelper.Configure(_managedGrid);
        GridHelper.AttachEmptyState(_managedGrid, () => "No saved Let's Encrypt auto-renewal profiles yet.\n\nIssue a certificate on the first tab to save one automatically.");

        tab.Controls.Add(_managedGrid);
        tab.Controls.Add(bar);
        tab.Controls.Add(banner);
    }

    private void ReloadManagedGrid()
    {
        var entries = AcmeClientService.LoadManagedEntries();
        var rows = entries
            .OrderBy(e => e.ExpiresUtc)
            .Select(e => new ManagedRow
            {
                Site = e.SiteName,
                Domains = string.Join(", ", e.Domains),
                Server = string.IsNullOrWhiteSpace(e.CustomDirectoryUrl)
                    ? (e.UseStaging ? "Let's Encrypt Staging" : "Let's Encrypt Production")
                    : e.CustomDirectoryUrl,
                Mode = e.UseDns01 ? "DNS-01" : "HTTP-01",
                Expires = e.ExpiresUtc.ToLocalTime().ToString("yyyy-MM-dd"),
                Thumbprint = e.LastThumbprint,
                Entry = e
            })
            .ToList();

        GridHelper.Bind(_managedGrid, rows);
        var prodKeyExists = File.Exists(AcmeClientService.GetAccountKeyPath(false, _customDirBox.Text));
        var stagKeyExists = File.Exists(AcmeClientService.GetAccountKeyPath(true, _customDirBox.Text));
        _managedSummary.Text = (rows.Count == 0
            ? "No managed ACME renewal profiles saved yet."
            : $"{rows.Count} managed profile(s) in acme-managed.json (renewed automatically when '--renew-acme' is enabled).") +
            $" Account keys: Production={(prodKeyExists ? "Present" : "Not created")}, Staging={(stagKeyExists ? "Present" : "Not created")}.";

        _switchProdBtn.Enabled = rows.Count > 0;
        _updateEmailBtn.Enabled = rows.Count > 0;
        _removeManagedBtn.Enabled = rows.Count > 0;
    }

    private void UpdateAllManagedEmail()
    {
        var entries = AcmeClientService.LoadManagedEntries();
        var current = entries.Count > 0 ? entries[0].Email : _emailBox.Text.Trim();
        using var dlg = new Form
        {
            Text = "Update ACME Alert Email",
            Width = 460,
            Height = 165,
            FormBorderStyle = FormBorderStyle.FixedDialog,
            MaximizeBox = false,
            MinimizeBox = false,
            StartPosition = FormStartPosition.CenterParent,
            BackColor = Color.White,
            Padding = new Padding(14)
        };
        var box = new TextBox { Dock = DockStyle.Top, Text = current, PlaceholderText = "alerts@example.com" };
        var ok = new Button { Text = "Save Email", DialogResult = DialogResult.OK };
        var cancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel };
        GridHelper.StylePrimaryButton(ok, minWidth: 110);
        var bar = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, ok, cancel);
        dlg.Controls.Add(box);
        dlg.Controls.Add(bar);
        dlg.AcceptButton = ok;
        dlg.CancelButton = cancel;
        if (dlg.ShowDialog(this) != DialogResult.OK) return;

        var count = AcmeClientService.UpdateManagedEmail(box.Text.Trim());
        ReloadManagedGrid();
        MessageBox.Show(this, $"Updated alert email on {count} managed ACME profile(s).", "Alert email updated", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    private void ResetAccountKeyUi()
    {
        var useStaging = _stagingRadio.Checked;
        var customDir = _customDirBox.Text.Trim();
        var keyPath = AcmeClientService.GetAccountKeyPath(useStaging, customDir);
        if (!File.Exists(keyPath))
        {
            MessageBox.Show(this, "No saved ACME account key exists yet for the currently selected server mode.", "No key found", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        if (MessageBox.Show(this,
                $"Delete local protected ACME account key?\n\n{keyPath}\n\nA fresh ES256 key will be generated on your next certificate request.",
                "Reset ACME account key", MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
            return;

        AcmeClientService.ResetAccountKey(useStaging, customDir);
        ReloadManagedGrid();
    }

    private async Task RunPort80TestAsync()
    {
        var domains = SelfSignedCertService.ParseSubjectAltNames(_domainsBox.Text);
        var host = domains.Count > 0 ? domains[0] : "";
        var root = _siteRootBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root))
        {
            MessageBox.Show(this, "Pick an existing IIS website disk folder first.", "Folder needed", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        _testPort80Btn.Enabled = false;
        _logBox.AppendText($"[{DateTime.Now:HH:mm:ss}] Testing http://{host}/.well-known/acme-challenge/ ...{Environment.NewLine}");
        try
        {
            var (ok, detail) = await AcmeClientService.TestPort80ChallengeAsync(root, host);
            _logBox.AppendText($"[{DateTime.Now:HH:mm:ss}] {detail}{Environment.NewLine}");
            MessageBox.Show(this, detail, ok ? "Port 80 challenge reachable" : "Port 80 check failed", MessageBoxButtons.OK, ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        }
        finally
        {
            if (!IsDisposed)
                _testPort80Btn.Enabled = !_dns01Checkbox.Checked;
        }
    }

    private async Task RenewDueManagedAsync()
    {
        if (!_isAdmin || _busy) return;
        _busy = true;
        _renewDueBtn.Enabled = false;
        try
        {
            var res = await AcmeClientService.RenewDueEntriesAsync(_iis, _backup, _bindings, 30);
            if (IsDisposed) return;

            if (res.RenewedCount > 0)
                AnyChangeApplied = true;
            ReloadManagedGrid();

            var body = res.CheckedCount == 0
                ? "All managed HTTP-01 certificates still have more than 30 days left before expiry."
                : $"Checked {res.CheckedCount} due item(s): {res.RenewedCount} renewed, {res.FailedCount} failed.\r\n\r\n{string.Join("\r\n", res.Messages)}";
            MessageBox.Show(this, body, "ACME Renewal Check", MessageBoxButtons.OK, res.FailedCount > 0 ? MessageBoxIcon.Warning : MessageBoxIcon.Information);
        }
        finally
        {
            _busy = false;
            if (!IsDisposed)
                _renewDueBtn.Enabled = _isAdmin;
        }
    }

    private void SwitchSelectedToProduction()
    {
        if (_managedGrid.CurrentRow?.DataBoundItem is not ManagedRow row)
        {
            MessageBox.Show(this, "Pick a profile in the table first.", "Nothing selected", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        var updated = row.Entry with { UseStaging = false, ExpiresUtc = DateTimeOffset.UtcNow };
        AcmeClientService.SaveManagedEntry(updated);
        ReloadManagedGrid();
        MessageBox.Show(this, $"Switched '{row.Domains}' to Let's Encrypt Production and marked it ready for renewal. Click 'Renew Due Now' or run the request tab to replace the test cert.", "Switched to Production", MessageBoxButtons.OK, MessageBoxIcon.Information);
    }

    private void RemoveSelectedManaged()
    {
        if (_managedGrid.CurrentRow?.DataBoundItem is not ManagedRow row)
            return;

        if (MessageBox.Show(this, $"Stop automatic renewals for '{row.Domains}'?", "Remove schedule", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
            return;

        AcmeClientService.RemoveManagedEntry(row.Entry);
        ReloadManagedGrid();
    }

    private void PopulateChoices(
        IReadOnlyList<BindingRecord> bindings,
        IReadOnlyList<PlainHttpBinding> plainHttpBindings,
        BindingRecord? preselected)
    {
        var pathBySiteId = plainHttpBindings
            .Where(p => !string.IsNullOrWhiteSpace(p.PhysicalPath))
            .GroupBy(p => p.SiteId)
            .ToDictionary(g => g.Key, g => g.First().PhysicalPath);

        var selectedIdx = 0;
        var idx = 0;

        foreach (var b in bindings)
        {
            pathBySiteId.TryGetValue(b.SiteId, out var path);
            var choice = new TargetSiteChoice
            {
                Label = $"{b.SiteName} — {b.DisplayHost} (HTTPS port {b.Port})",
                HostName = string.IsNullOrWhiteSpace(b.HostName) ? "" : b.HostName,
                PhysicalPath = Environment.ExpandEnvironmentVariables(path ?? @"C:\inetpub\wwwroot"),
                Binding = b
            };
            _sitePicker.Items.Add(choice);
            if (preselected is not null &&
                b.SiteId == preselected.SiteId &&
                string.Equals(b.BindingInformation, preselected.BindingInformation, StringComparison.OrdinalIgnoreCase))
            {
                selectedIdx = idx;
            }
            idx++;
        }

        foreach (var p in plainHttpBindings)
        {
            if (bindings.Any(b => b.SiteId == p.SiteId &&
                                  string.Equals(b.HostName, p.HostName, StringComparison.OrdinalIgnoreCase)))
                continue;

            _sitePicker.Items.Add(new TargetSiteChoice
            {
                Label = $"{p.SiteName} — {(string.IsNullOrWhiteSpace(p.HostName) ? "(All Unassigned)" : p.HostName)} (HTTP only, port {p.Port})",
                HostName = p.HostName,
                PhysicalPath = Environment.ExpandEnvironmentVariables(string.IsNullOrWhiteSpace(p.PhysicalPath) ? @"C:\inetpub\wwwroot" : p.PhysicalPath),
                Binding = null
            });
        }

        _sitePicker.Items.Add(new TargetSiteChoice
        {
            Label = "(Custom domain and folder)",
            HostName = "",
            PhysicalPath = @"C:\inetpub\wwwroot",
            Binding = null
        });

        _sitePicker.SelectedIndex = Math.Min(selectedIdx, _sitePicker.Items.Count - 1);
    }

    private void OnSitePicked()
    {
        if (_sitePicker.SelectedItem is not TargetSiteChoice choice)
            return;

        if (!string.IsNullOrWhiteSpace(choice.HostName))
            _domainsBox.Text = choice.HostName;
        if (!string.IsNullOrWhiteSpace(choice.PhysicalPath))
            _siteRootBox.Text = choice.PhysicalPath;

        _attachBindingCheckbox.Enabled = _isAdmin && choice.Binding is not null;
        if (!_attachBindingCheckbox.Enabled)
        {
            _attachBindingCheckbox.Checked = false;
        }
        else if (choice.Binding is { } b && (b.SslFlags & 2) != 0)
        {
            _attachBindingCheckbox.Text = "Save new .pfx into Shared Certificate Folder (CCS) and test TLS";
            _attachBindingCheckbox.Checked = true;
        }
        else
        {
            _attachBindingCheckbox.Text = "Automatically attach the new certificate to the selected HTTPS binding and test TLS";
        }
    }

    private void BrowseSiteFolder()
    {
        using var dlg = new FolderBrowserDialog
        {
            Description = "Choose the physical root folder of your IIS website (where .well-known\\acme-challenge will be created)",
            InitialDirectory = Directory.Exists(_siteRootBox.Text) ? _siteRootBox.Text : @"C:\inetpub"
        };
        if (dlg.ShowDialog(this) == DialogResult.OK)
            _siteRootBox.Text = dlg.SelectedPath;
    }

    private Task<bool> PromptUserForDns01TxtAsync(string recordName, string txtValue, CancellationToken ct)
    {
        var tcs = new TaskCompletionSource<bool>();
        if (IsDisposed || ct.IsCancellationRequested)
        {
            tcs.TrySetResult(false);
            return tcs.Task;
        }

        BeginInvoke(() =>
        {
            using var prompt = new Form
            {
                Text = "Add DNS TXT Record (DNS-01)",
                Width = 620,
                Height = 310,
                FormBorderStyle = FormBorderStyle.FixedDialog,
                MaximizeBox = false,
                MinimizeBox = false,
                StartPosition = FormStartPosition.CenterParent,
                BackColor = Color.White,
                Padding = new Padding(14)
            };

            var info = new Label
            {
                Dock = DockStyle.Top,
                AutoSize = true,
                MaximumSize = new Size(570, 0),
                Text = "Create this DNS TXT record at your DNS provider, wait 1–2 minutes for propagation, then click 'Verify & Continue':"
            };

            var recordBox = new TextBox
            {
                ReadOnly = true,
                Dock = DockStyle.Top,
                Font = new Font("Consolas", 10f),
                Text = $"Host / Name: {recordName}"
            };
            var valueBox = new TextBox
            {
                ReadOnly = true,
                Dock = DockStyle.Top,
                Font = new Font("Consolas", 10f),
                Text = txtValue
            };

            var copyBtn = new Button { Text = "Copy TXT Value" };
            copyBtn.Click += (_, _) => Clipboard.SetText(txtValue);
            var okBtn = new Button { Text = "Verify && Continue", DialogResult = DialogResult.OK };
            var cancelBtn = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel };
            GridHelper.StyleButton(copyBtn, minWidth: 120);
            GridHelper.StylePrimaryButton(okBtn, minWidth: 145);
            GridHelper.StyleButton(cancelBtn, minWidth: 90);

            var bar = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, okBtn, cancelBtn, copyBtn);
            prompt.Controls.Add(valueBox);
            prompt.Controls.Add(recordBox);
            prompt.Controls.Add(info);
            prompt.Controls.Add(bar);
            prompt.AcceptButton = okBtn;
            prompt.CancelButton = cancelBtn;

            tcs.TrySetResult(prompt.ShowDialog(this) == DialogResult.OK);
        });

        return tcs.Task;
    }

    private async Task StartIssuanceAsync()
    {
        if (_busy) return;
        if (!_isAdmin)
        {
            MessageBox.Show(
                this,
                $"Please restart {AppInfo.ProductName} as Administrator so it can save the new certificate into Windows LocalMachine\\My.",
                "Administrator required",
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning);
            return;
        }

        var domains = SelfSignedCertService.ParseSubjectAltNames(_domainsBox.Text);
        if (domains.Count == 0)
        {
            MessageBox.Show(this, "Enter at least one public DNS domain name (for example: shop.example.com).", "Domain needed", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        var useDns01 = _dns01Checkbox.Checked;
        var root = _siteRootBox.Text.Trim();
        if (!useDns01 && (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root)))
        {
            MessageBox.Show(this, "Choose an existing website folder on disk so the HTTP-01 challenge file can be served on port 80 (or enable DNS-01).", "Folder not found", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        if (_productionRadio.Checked && string.IsNullOrWhiteSpace(_customDirBox.Text))
        {
            var existing = AcmeClientService.FindExistingValidMachineCert(domains);
            if (existing.Found && MessageBox.Show(
                    this,
                    $"A valid certificate already exists in Windows LocalMachine\\My for these domain(s):\r\n\r\n" +
                    $"Thumbprint: {existing.Thumbprint}\r\nExpires: {existing.NotAfter:yyyy-MM-dd}\r\n\r\n" +
                    "Requesting a second certificate unnecessarily counts toward Let's Encrypt duplicate rate limits. Continue anyway?",
                    "Valid certificate already installed",
                    MessageBoxButtons.YesNo,
                    MessageBoxIcon.Question,
                    MessageBoxDefaultButton.Button2) != DialogResult.Yes)
            {
                return;
            }

            if (domains.Count > 0)
            {
                var caa = await new DnsCaaLookupService().CheckAsync(domains[0]);
                if (IsDisposed) return;
                _logBox.AppendText($"[{DateTime.Now:HH:mm:ss}] DNS CAA pre-flight: {caa.Summary}{Environment.NewLine}");
                if (!caa.AllowsIssuer && MessageBox.Show(
                        this,
                        $"{caa.Summary}\r\n\r\nLet's Encrypt will reject orders unless a CAA record lists letsencrypt.org (or CAA records are removed).\r\n\r\nContinue anyway?",
                        "DNS CAA blocks issuance",
                        MessageBoxButtons.YesNo,
                        MessageBoxIcon.Warning,
                        MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                {
                    return;
                }
            }

            if (!useDns01)
            {
                _issueBtn.Enabled = false;
                _logBox.AppendText($"[{DateTime.Now:HH:mm:ss}] Running automatic port-80 pre-flight check before Production order...{Environment.NewLine}");
                var (portOk, portDetail) = await AcmeClientService.TestPort80ChallengeAsync(root, domains[0]);
                if (IsDisposed) return;
                _issueBtn.Enabled = true;
                _logBox.AppendText($"[{DateTime.Now:HH:mm:ss}] Pre-flight: {portDetail}{Environment.NewLine}");
                if (!portOk && MessageBox.Show(
                        this,
                        $"Automatic port-80 check reported a problem:\r\n\r\n{portDetail}\r\n\r\n" +
                        "Sending a Production order now is likely to fail and count toward Let's Encrypt hourly rate limits. " +
                        "Fix port 80 or test with Staging first.\r\n\r\nContinue anyway?",
                        "Port 80 pre-flight warning",
                        MessageBoxButtons.YesNo,
                        MessageBoxIcon.Warning,
                        MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                {
                    return;
                }
            }
        }

        _busy = true;
        _cts = new CancellationTokenSource();
        _issueBtn.Enabled = false;
        _cancelReqBtn.Enabled = true;
        _progressBar.Visible = true;
        _logBox.Clear();

        try
        {
            var dnsKind = (AcmeDnsProviderKind)_dnsProviderCombo.SelectedIndex;
            var acme = new AcmeClientService();
            var req = new AcmeOrderRequest(
                domains,
                root,
                _emailBox.Text.Trim(),
                UseStaging: _stagingRadio.Checked,
                CustomDirectoryUrl: _customDirBox.Text.Trim(),
                EabKeyId: _eabKidBox.Text.Trim(),
                EabHmacKey: _eabHmacBox.Text.Trim(),
                UseDns01: useDns01,
                PromptDns01Txt: useDns01 && dnsKind == AcmeDnsProviderKind.Manual ? PromptUserForDns01TxtAsync : null,
                DnsProviderKind: useDns01 ? dnsKind : AcmeDnsProviderKind.Manual,
                DnsConfigTarget: _dnsTargetBox.Text.Trim(),
                DnsApiToken: _dnsTokenBox.Text.Trim());

            var res = await acme.IssueAndInstallAsync(req, line =>
            {
                if (IsDisposed) return;
                BeginInvoke(() => _logBox.AppendText($"[{DateTime.Now:HH:mm:ss}] {line}{Environment.NewLine}"));
            }, _cts.Token);

            if (IsDisposed) return;
            if (!res.Ok)
            {
                _recordJournal?.Invoke("ACME issuance", domains[0], res.Error, false, "ACME request failed");
                MessageBox.Show(this, res.Error, "ACME certificate failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
                return;
            }

            IssuedThumbprint = res.Thumbprint;
            AnyChangeApplied = true;
            _recordJournal?.Invoke(
                "ACME issuance",
                domains[0],
                $"Issued certificate {res.Thumbprint}",
                true,
                $"Expires {res.NotAfter:yyyy-MM-dd}");

            var finalSummary = $"Certificate installed to LocalMachine\\My.\r\nThumbprint: {res.Thumbprint}\r\nExpires: {res.NotAfter:yyyy-MM-dd}";
            var picked = _sitePicker.SelectedItem as TargetSiteChoice;

            if (_attachBindingCheckbox.Checked && picked?.Binding is { } target)
            {
                if ((target.SslFlags & 2) != 0 && res.IssuedPfxBytes is { Length: > 0 })
                {
                    _logBox.AppendText($"[{DateTime.Now:HH:mm:ss}] Saving certificate into Central Certificate Store (CCS) for '{target.DisplayHost}'...{Environment.NewLine}");
                    var ccsRes = await Task.Run(() => AcmeClientService.DeployPfxToCcsBinding(target, res.IssuedPfxBytes, domains, _backup));
                    var ccsNote = ccsRes.Ok ? ccsRes.Detail : $"CCS warning: {ccsRes.Error}";
                    _logBox.AppendText($"[{DateTime.Now:HH:mm:ss}] {ccsNote}{Environment.NewLine}");
                    finalSummary += "\r\n\r\n" + ccsNote;
                }
                else if ((target.SslFlags & 2) == 0)
                {
                    _logBox.AppendText($"[{DateTime.Now:HH:mm:ss}] Attaching certificate to IIS site '{target.SiteName}' ({target.BindingInformation})...{Environment.NewLine}");
                    await Task.Run(() => _iis.AssignCertificate(target, res.Thumbprint, "My", _backup));
                }

                var probe = await _tlsProbe.ProbeAsync(target, CancellationToken.None);
                var tlsNote = probe.Succeeded
                    ? $"Live TLS verified ({probe.TlsVersion}, {probe.ChainStatus})."
                    : $"Assigned in IIS; local TLS note: {probe.Error}";
                _logBox.AppendText($"[{DateTime.Now:HH:mm:ss}] {tlsNote}{Environment.NewLine}");
                finalSummary += "\r\n\r\n" + tlsNote;
            }

            try
            {
                var dnsSecretId = "";
                if (req.UseDns01 && req.DnsProviderKind != AcmeDnsProviderKind.Manual && !string.IsNullOrWhiteSpace(req.DnsApiToken))
                {
                    dnsSecretId = $"dns-{Guid.NewGuid():N}";
                    AcmeDnsProviderService.SaveProtectedSecret(dnsSecretId, req.DnsApiToken);
                }

                AcmeClientService.SaveManagedEntry(new AcmeManagedEntry(
                    SiteName: picked?.Binding?.SiteName ?? (picked?.Label ?? domains[0]),
                    SiteId: picked?.Binding?.SiteId ?? 0,
                    BindingInformation: picked?.Binding?.BindingInformation ?? "",
                    Domains: domains,
                    SitePhysicalPath: root,
                    Email: _emailBox.Text.Trim(),
                    UseStaging: req.UseStaging,
                    LastThumbprint: res.Thumbprint,
                    ExpiresUtc: res.NotAfter.ToUniversalTime(),
                    LastRenewedUtc: DateTimeOffset.UtcNow,
                    CustomDirectoryUrl: req.CustomDirectoryUrl,
                    EabKeyId: req.EabKeyId,
                    UseDns01: req.UseDns01,
                    DnsProviderKind: req.DnsProviderKind,
                    DnsConfigTarget: req.DnsConfigTarget,
                    DnsSecretId: dnsSecretId));
                ReloadManagedGrid();
                _logBox.AppendText($"[{DateTime.Now:HH:mm:ss}] Saved renewal profile to acme-managed.json.{Environment.NewLine}");
            }
            catch
            {
                // Non-fatal if %ProgramData% is not writable.
            }

            MessageBox.Show(this, finalSummary, "ACME certificate ready", MessageBoxButtons.OK, MessageBoxIcon.Information);

            if (!req.UseStaging && !req.UseDns01 && _isAdmin)
                OfferAutoRenewalTaskIfUnconfigured();
        }
        finally
        {
            _cts?.Dispose();
            _cts = null;
            _busy = false;
            if (!IsDisposed)
            {
                _progressBar.Visible = false;
                _issueBtn.Enabled = true;
                _cancelReqBtn.Enabled = false;
            }
        }
    }

    private static Label MakeFieldLabel(string text) => new()
    {
        Text = text,
        AutoSize = true,
        Anchor = AnchorStyles.Left,
        Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
        Margin = new Padding(0, 7, 8, 7)
    };

    private void OfferAutoRenewalTaskIfUnconfigured()
    {
        var sched = new ScheduledTaskService();
        var current = sched.Inspect();
        var parsed = ScheduledTaskService.ParseAuditArguments(current.ArgumentsDisplay);
        if (current.Exists && current.Enabled && parsed.AutoRenewAcme)
            return;

        if (MessageBox.Show(
                this,
                "Let's Encrypt certificates expire every 90 days.\r\n\r\n" +
                "Turn on automatic daily renewal in Windows Task Scheduler now so MICRO renews this certificate automatically before it expires?",
                "Enable automatic certificate renewal?",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question,
                MessageBoxDefaultButton.Button1) != DialogResult.Yes)
        {
            return;
        }

        var cfg = new ScheduledAuditConfig(
            Enabled: true,
            Daily: current.Exists ? current.IsDaily : true,
            Hour: current.Exists ? current.Hour : 8,
            Minute: current.Exists ? current.Minute : 0,
            IncludeTlsProbe: current.Exists ? parsed.IncludeTlsProbe : true,
            IncludeTlsAudit: current.Exists && parsed.IncludeTlsAudit,
            FailOnWarning: current.Exists ? parsed.FailOnWarning : true,
            WebhookUrl: current.Exists ? parsed.WebhookUrl : "",
            AutoRenewAcme: true);

        var (ok, err) = sched.Save(cfg);
        if (!ok)
            MessageBox.Show(this, $"Could not enable automatic renewal task: {err}", "Task Scheduler note", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        else
            _logBox.AppendText($"[{DateTime.Now:HH:mm:ss}] Enabled Windows Task Scheduler auto-renewal (--renew-acme).{Environment.NewLine}");
    }
}
