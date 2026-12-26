using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;

namespace MicronIISSSLManager.UI;

/// <summary>
/// Beginner-friendly built-in Let's Encrypt (ACME v2 HTTP-01) certificate requester that writes the
/// validation challenge file directly into the IIS site folder, obtains a trusted certificate in
/// pure C#, installs it into <c>LocalMachine\My</c>, and optionally attaches it to IIS.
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

    private readonly IisService _iis;
    private readonly TlsProbeService _tlsProbe;
    private readonly BackupService _backup;
    private readonly bool _isAdmin;
    private readonly Action<string, string, string, bool, string>? _recordJournal;

    private readonly ComboBox _sitePicker = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 460 };
    private readonly TextBox _domainsBox = new() { PlaceholderText = "e.g. app.example.com, www.example.com" };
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
    private readonly Button _issueBtn = new() { Text = "Get Free Certificate Now" };
    private readonly Button _cancelReqBtn = new() { Text = "Cancel Request", Enabled = false };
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
        _isAdmin = isAdministrator;
        _recordJournal = recordJournal;

        Text = "Get a Free Public Certificate (Let's Encrypt / ACME)";
        GridHelper.ApplyAppIcon(this);
        Width = 760;
        Height = 660;
        MinimumSize = new Size(640, 560);
        StartPosition = FormStartPosition.CenterParent;
        BackColor = Color.White;

        var header = GridHelper.CreatePageHeader(
            "Get a free public certificate (Let's Encrypt)",
            "Automatically proves domain ownership over HTTP port 80 inside IIS, installs the signed certificate, and attaches it to your website.");

        var form = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 2,
            Padding = new Padding(16, 8, 16, 8),
            BackColor = Color.White
        };
        form.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 165));
        form.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

        PopulateChoices(bindings, plainHttpBindings, preselectedBinding);
        _sitePicker.SelectedIndexChanged += (_, _) => OnSitePicked();

        var browseFolderBtn = new Button { Text = "Browse…", AutoSize = true };
        GridHelper.StyleButton(browseFolderBtn, minWidth: 85);
        browseFolderBtn.Click += (_, _) => BrowseSiteFolder();

        var rootRow = new TableLayoutPanel { Dock = DockStyle.Fill, AutoSize = true, ColumnCount = 2, Margin = new Padding(0) };
        rootRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        rootRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        _siteRootBox.Dock = DockStyle.Fill;
        rootRow.Controls.Add(_siteRootBox, 0, 0);
        rootRow.Controls.Add(browseFolderBtn, 1, 0);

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

        if (!_isAdmin)
        {
            _attachBindingCheckbox.Checked = false;
            _attachBindingCheckbox.Enabled = false;
            _attachBindingCheckbox.Text += " (Run as Administrator to install to LocalMachine and bind IIS)";
        }

        var noteBanner = new Label
        {
            Text = "Requirement: This server must be reachable from the internet on HTTP port 80 for the domain name(s) above so Let's Encrypt can read /.well-known/acme-challenge/.",
            Dock = DockStyle.Top,
            AutoSize = true,
            MaximumSize = new Size(710, 0),
            Padding = new Padding(16, 6, 16, 8),
            ForeColor = Color.FromArgb(146, 64, 14),
            BackColor = Color.FromArgb(255, 251, 235)
        };

        var logHost = new Panel { Dock = DockStyle.Fill, Padding = new Padding(16, 8, 16, 8) };
        logHost.Controls.Add(_logBox);
        logHost.Controls.Add(_progressBar);

        _issueBtn.Click += async (_, _) => await StartIssuanceAsync();
        _cancelReqBtn.Click += (_, _) => _cts?.Cancel();
        GridHelper.StylePrimaryButton(_issueBtn, minWidth: 195);
        GridHelper.StyleButton(_cancelReqBtn, minWidth: 120);
        GridHelper.StyleButton(_closeBtn, minWidth: 92);

        var bottom = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, _issueBtn, _cancelReqBtn, _closeBtn);

        Controls.Add(logHost);
        Controls.Add(noteBanner);
        Controls.Add(form);
        Controls.Add(header);
        Controls.Add(bottom);
        CancelButton = _closeBtn;

        if (_sitePicker.Items.Count > 0)
            OnSitePicked();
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

        _attachBindingCheckbox.Enabled = _isAdmin && choice.Binding is not null && (choice.Binding.SslFlags & 2) == 0;
        if (!_attachBindingCheckbox.Enabled)
            _attachBindingCheckbox.Checked = false;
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

    private async Task StartIssuanceAsync()
    {
        if (_busy) return;
        if (!_isAdmin)
        {
            MessageBox.Show(
                this,
                "Please restart MICRO-ISS-Manager as Administrator so it can save the new certificate into Windows LocalMachine\\My.",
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

        var root = _siteRootBox.Text.Trim();
        if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root))
        {
            MessageBox.Show(this, "Choose an existing website folder on disk so the HTTP-01 challenge file can be served on port 80.", "Folder not found", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        _busy = true;
        _cts = new CancellationTokenSource();
        _issueBtn.Enabled = false;
        _cancelReqBtn.Enabled = true;
        _progressBar.Visible = true;
        _logBox.Clear();

        try
        {
            var acme = new AcmeClientService();
            var req = new AcmeOrderRequest(
                domains,
                root,
                _emailBox.Text.Trim(),
                UseStaging: _stagingRadio.Checked);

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
                $"Issued {(req.UseStaging ? "Staging" : "Production")} certificate {res.Thumbprint}",
                true,
                $"Expires {res.NotAfter:yyyy-MM-dd}");

            var finalSummary = $"Certificate installed to LocalMachine\\My.\r\nThumbprint: {res.Thumbprint}\r\nExpires: {res.NotAfter:yyyy-MM-dd}";
            var picked = _sitePicker.SelectedItem as TargetSiteChoice;

            if (_attachBindingCheckbox.Checked &&
                picked?.Binding is { } target &&
                (target.SslFlags & 2) == 0)
            {
                _logBox.AppendText($"[{DateTime.Now:HH:mm:ss}] Attaching certificate to IIS site '{target.SiteName}' ({target.BindingInformation})...{Environment.NewLine}");
                await Task.Run(() => _iis.AssignCertificate(target, res.Thumbprint, "My", _backup));
                var probe = await _tlsProbe.ProbeAsync(target, CancellationToken.None);
                var tlsNote = probe.Succeeded
                    ? $"Live TLS verified ({probe.TlsVersion}, {probe.ChainStatus})."
                    : $"Assigned in IIS; local TLS note: {probe.Error}";
                _logBox.AppendText($"[{DateTime.Now:HH:mm:ss}] {tlsNote}{Environment.NewLine}");
                finalSummary += "\r\n\r\n" + tlsNote;
            }

            try
            {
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
                    LastRenewedUtc: DateTimeOffset.UtcNow));
                _logBox.AppendText($"[{DateTime.Now:HH:mm:ss}] Saved renewal profile to acme-managed.json for --renew-acme automation.{Environment.NewLine}");
            }
            catch
            {
                // Non-fatal if %ProgramData% is not writable when non-admin or sandboxed.
            }

            MessageBox.Show(this, finalSummary, "ACME certificate ready", MessageBoxButtons.OK, MessageBoxIcon.Information);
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
}
