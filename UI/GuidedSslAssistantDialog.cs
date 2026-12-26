using System.ComponentModel;
using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;

namespace MicronIISSSLManager.UI;

public enum AssistantAction
{
    None = 0,
    AssignCertificate = 1,
    VerifyLiveTls = 2,
    AddHttpsBinding = 3,
    OpenRenewals = 4,
    OpenHttpCoverage = 5,
    InspectCertificate = 6,
    FixAllBrokenOrExpiring = 7,
    OpenAcme = 8,
    CheckReachability = 9,
    OpenSecurityPack = 10,
    RunAutoPilotFix = 11,
    OpenIisPatches = 12,
    SavePdfReport = 13,
    OpenExpiryRoadmap = 14
}

/// <summary>
/// Step-by-step assistant that helps any user fix a certificate problem, add a secure website,
/// or test a website. It uses plain words and names each button in the guidance text.
/// </summary>
public sealed class GuidedSslAssistantDialog : Form
{
    private const string AssignButtonText = "1. Choose or add a certificate…";
    private const string VerifyButtonText = "2. Test the website now";
    private const string InspectButtonText = "See certificate details";
    private const string AddButtonText = "Add a secure website…";
    private const string CoverageButtonText = "Check for unsafe links";

    private sealed class SiteOption
    {
        [DisplayName("Result")]
        public string PlainStatus { get; init; } = "";

        [DisplayName("Website")]
        public string SiteName { get; init; } = "";

        [DisplayName("Web address")]
        public string HostDisplay { get; init; } = "";

        [DisplayName("Certificate ends")]
        public string Expires { get; init; } = "";

        [Browsable(false)]
        public BindingRecord Binding { get; init; } = new();

        [Browsable(false)]
        public RowTone Tone { get; init; }
    }

    private readonly DataGridView _grid = new();
    private readonly Label _guidanceTitle = new();
    private readonly Label _guidanceBody = new();
    private readonly Button _assignBtn = new() { Text = AssignButtonText };
    private readonly Button _verifyBtn = new() { Text = VerifyButtonText };
    private readonly Button _inspectBtn = new() { Text = InspectButtonText };
    private readonly Button _addBtn = new() { Text = AddButtonText };
    private readonly Button _coverageBtn = new() { Text = CoverageButtonText };
    private readonly Button _acmeBtn = new() { Text = "Get free cert (ACME)…" };
    private readonly Button _reachBtn = new() { Text = "Check firewall & DNS…" };
    private readonly Button _securityPackBtn = new() { Text = "Security pack…" };
    private readonly Button _autoPilotBtn = new() { Text = "Auto-Pilot Batch Fix…" };
    private readonly Button _patchesBtn = new() { Text = "IIS Security Patches…" };
    private readonly Button _roadmapBtn = new() { Text = "Expiry Roadmap…" };
    private readonly Button _pdfBtn = new() { Text = "Save PDF Fix Guide…" };
    private readonly Button _fixAllBtn = new() { Text = "Fix all broken websites…", Visible = false };

    public AssistantAction ChosenAction { get; private set; } = AssistantAction.None;
    public BindingRecord? ChosenBinding { get; private set; }

    public GuidedSslAssistantDialog(IReadOnlyList<BindingRecord> bindings, bool iisAvailable)
    {
        Text = "Fix a problem — step by step";
        GridHelper.ApplyAppIcon(this);
        Width = 980;
        Height = 650;
        MinimumSize = new Size(760, 500);
        StartPosition = FormStartPosition.CenterParent;

        var header = GridHelper.CreatePageHeader(
            "Fix a problem — step by step",
            "Step 1: Pick a website in the list. Step 2: Read the message about it. Step 3: Click the button for what you want to do.");

        var rows = bindings
            .Select(b =>
            {
                var critical = IisService.IsBindingCritical(b);
                var warn = IisService.IsBindingWarning(b);
                var status = critical
                    ? $"Needs fixing: {DescribePlainIssue(b)}"
                    : warn
                        ? $"Check soon: {DescribePlainIssue(b)}"
                        : "All good";
                return new SiteOption
                {
                    PlainStatus = status,
                    SiteName = b.SiteName,
                    HostDisplay = string.IsNullOrWhiteSpace(b.HostName) ? b.BindingInformation : $"{b.HostName} (port {b.Port})",
                    Expires = string.IsNullOrWhiteSpace(b.CertificateExpiry) ? "—" : b.CertificateExpiry,
                    Binding = b,
                    Tone = critical ? RowTone.Bad : warn ? RowTone.Warn : RowTone.Good
                };
            })
            .OrderByDescending(r => r.Tone)
            .ThenBy(r => r.SiteName, StringComparer.OrdinalIgnoreCase)
            .ToList();

        GridHelper.Configure(_grid);
        GridHelper.AttachRowTone<SiteOption>(_grid, r => r.Tone);
        GridHelper.AttachEmptyState(_grid, () => iisAvailable
            ? $"No secure websites were found in IIS yet.\n\nClick '{AddButtonText}' below to set up your first secure (HTTPS) website."
            : "MICRON could not read your websites yet.\n\nIf IIS is installed, close this window and start MICRON as administrator. Then MICRON can read your websites.");

        _grid.SelectionChanged += (_, _) => UpdateGuidance();
        _grid.CellDoubleClick += (_, e) =>
        {
            if (e.RowIndex >= 0 && _grid.Rows[e.RowIndex].DataBoundItem is SiteOption opt)
                Choose(AssistantAction.AssignCertificate, opt.Binding);
        };

        var guidanceBox = new Panel
        {
            Dock = DockStyle.Bottom,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Padding = new Padding(14, 10, 14, 10),
            BackColor = Color.FromArgb(248, 250, 252),
            BorderStyle = BorderStyle.FixedSingle
        };
        _guidanceTitle.AutoSize = true;
        _guidanceTitle.Dock = DockStyle.Top;
        _guidanceTitle.Font = new Font("Segoe UI", 10.5f, FontStyle.Bold);
        _guidanceTitle.ForeColor = Color.FromArgb(15, 23, 42);
        _guidanceBody.AutoSize = true;
        _guidanceBody.Dock = DockStyle.Top;
        _guidanceBody.MaximumSize = new Size(920, 0);
        _guidanceBody.ForeColor = Color.FromArgb(51, 65, 85);
        _guidanceBody.Padding = new Padding(0, 4, 0, 8);

        var actionRow = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            FlowDirection = FlowDirection.LeftToRight,
            WrapContents = true
        };
        var brokenCount = rows.Count(r => r.Tone == RowTone.Bad || r.Tone == RowTone.Warn);
        _fixAllBtn.Visible = brokenCount > 0;
        if (brokenCount > 0)
            _fixAllBtn.Text = $"Fix all {brokenCount} issue(s)…";

        GridHelper.StylePrimaryButton(_assignBtn, minWidth: 220);
        GridHelper.StylePrimaryButton(_fixAllBtn, minWidth: 195);
        GridHelper.StyleButton(_verifyBtn, minWidth: 195);
        GridHelper.StyleButton(_inspectBtn, minWidth: 165);
        GridHelper.StyleButton(_addBtn, minWidth: 185);
        GridHelper.StyleButton(_coverageBtn, minWidth: 175);
        GridHelper.StyleButton(_acmeBtn, minWidth: 175);
        GridHelper.StyleButton(_reachBtn, minWidth: 180);
        GridHelper.StyleButton(_securityPackBtn, minWidth: 145);
        GridHelper.StyleButton(_autoPilotBtn, minWidth: 175);
        GridHelper.StyleButton(_patchesBtn, minWidth: 175);
        GridHelper.StyleButton(_roadmapBtn, minWidth: 155);
        GridHelper.StyleButton(_pdfBtn, minWidth: 165);

        _assignBtn.Click += (_, _) => ChooseSelected(AssistantAction.AssignCertificate);
        _fixAllBtn.Click += (_, _) => Choose(AssistantAction.FixAllBrokenOrExpiring, null);
        _verifyBtn.Click += (_, _) => ChooseSelected(AssistantAction.VerifyLiveTls);
        _inspectBtn.Click += (_, _) => ChooseSelected(AssistantAction.InspectCertificate);
        _addBtn.Click += (_, _) => Choose(AssistantAction.AddHttpsBinding, null);
        _coverageBtn.Click += (_, _) => Choose(AssistantAction.OpenHttpCoverage, null);
        _acmeBtn.Click += (_, _) => ChooseSelected(AssistantAction.OpenAcme);
        _reachBtn.Click += (_, _) => ChooseSelected(AssistantAction.CheckReachability);
        _securityPackBtn.Click += (_, _) => Choose(AssistantAction.OpenSecurityPack, null);
        _autoPilotBtn.Click += (_, _) => Choose(AssistantAction.RunAutoPilotFix, null);
        _patchesBtn.Click += (_, _) => Choose(AssistantAction.OpenIisPatches, null);
        _roadmapBtn.Click += (_, _) => Choose(AssistantAction.OpenExpiryRoadmap, null);
        _pdfBtn.Click += (_, _) => Choose(AssistantAction.SavePdfReport, null);

        actionRow.Controls.AddRange([_assignBtn, _fixAllBtn, _autoPilotBtn, _patchesBtn, _verifyBtn, _inspectBtn, _addBtn, _coverageBtn, _acmeBtn, _reachBtn, _securityPackBtn, _roadmapBtn, _pdfBtn]);
        guidanceBox.Controls.Add(actionRow);
        guidanceBox.Controls.Add(_guidanceBody);
        guidanceBox.Controls.Add(_guidanceTitle);

        var close = new Button { Text = "Close", DialogResult = DialogResult.Cancel };
        var bottom = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, close);

        Controls.Add(_grid);
        Controls.Add(header);
        Controls.Add(guidanceBox);
        Controls.Add(bottom);
        CancelButton = close;

        GridHelper.Bind(_grid, rows);
        UpdateGuidance();
        GridHelper.ApplyAccessibilityIfEnabled(this);
    }

    private void UpdateGuidance()
    {
        if (_grid.CurrentRow?.DataBoundItem is not SiteOption opt)
        {
            _guidanceTitle.Text = "Step 1: Pick a website in the list above";
            _guidanceBody.Text = $"After you pick a website, MICRON shows what is wrong in plain words. Then choose '{AssignButtonText}' to fix a certificate problem, or '{AddButtonText}' to set up a new secure website.";
            _assignBtn.Enabled = false;
            _verifyBtn.Enabled = false;
            _inspectBtn.Enabled = false;
            return;
        }

        var b = opt.Binding;
        var isCcs = (b.SslFlags & 2) != 0;
        _assignBtn.Enabled = !isCcs;
        _verifyBtn.Enabled = true;
        _inspectBtn.Enabled = !string.IsNullOrWhiteSpace(b.CertificateThumbprint) || isCcs;

        if (isCcs)
        {
            _guidanceTitle.Text = $"Selected: {b.SiteName} ({opt.HostDisplay}) — certificate comes from the Central Store";
            _guidanceBody.Text = $"This website gets its certificate from a shared folder called the Central Store. MICRON finds the file by the website name. You can test the website now with '{VerifyButtonText}'. To change or replace the certificate file, open the 'Central Store' tab.";
        }
        else if (IisService.IsBindingCritical(b))
        {
            _guidanceTitle.Text = $"Needs fixing: {b.SiteName} ({opt.HostDisplay})";
            _guidanceBody.Text = $"{DescribePlainIssue(b)}. Click '{AssignButtonText}' to install a .pfx certificate, 'Get free cert (ACME)…' for a free Let's Encrypt certificate, or 'Check firewall & DNS…' if visitors cannot connect.";
        }
        else if (IisService.IsBindingWarning(b))
        {
            _guidanceTitle.Text = $"Check soon: {b.SiteName} ({opt.HostDisplay})";
            _guidanceBody.Text = $"{DescribePlainIssue(b)}. Click '{AssignButtonText}' or 'Get free cert (ACME)…' to replace it before it ends, or click '{VerifyButtonText}' to test live.";
        }
        else
        {
            _guidanceTitle.Text = $"All good: {b.SiteName} ({opt.HostDisplay})";
            _guidanceBody.Text = $"The certificate for this website is valid and ends on {b.CertificateExpiry}. Click '{VerifyButtonText}' to check that visitors receive the right certificate.";
        }
    }

    private void ChooseSelected(AssistantAction action)
    {
        if (_grid.CurrentRow?.DataBoundItem is SiteOption opt)
            Choose(action, opt.Binding);
    }

    private void Choose(AssistantAction action, BindingRecord? binding)
    {
        ChosenAction = action;
        ChosenBinding = binding;
        DialogResult = DialogResult.OK;
        Close();
    }

    private static string DescribePlainIssue(BindingRecord b)
    {
        if (b.CertificateStatus.Contains("Missing from store", StringComparison.OrdinalIgnoreCase))
            return "No working certificate is installed for this website";
        if (b.CertificateStatus.Contains("No private key", StringComparison.OrdinalIgnoreCase))
            return "The certificate is missing the secret part (private key) that the website needs";
        if (b.CertificateStatus.Contains("Expired", StringComparison.OrdinalIgnoreCase))
            return $"The certificate ended on {b.CertificateExpiry}";
        if (b.CertificateStatus.Contains("Host mismatch", StringComparison.OrdinalIgnoreCase))
            return $"The certificate is for a different web address, not '{b.DisplayHost}'";
        if (b.CertificateStatus.Contains("Expires within", StringComparison.OrdinalIgnoreCase))
            return $"The certificate ends soon ({b.CertificateExpiry})";
        if (!string.IsNullOrWhiteSpace(b.LiveTls) && IisService.IsBindingCritical(b))
            return b.LiveTls;
        return string.IsNullOrWhiteSpace(b.CertificateStatus) ? "Needs a check" : b.CertificateStatus;
    }
}
