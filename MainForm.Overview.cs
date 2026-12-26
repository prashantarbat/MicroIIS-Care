using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;
using MicronIISSSLManager.UI;

namespace MicronIISSSLManager;

public sealed partial class MainForm
{
    private readonly Label _dashboardHealth = new();
    private readonly Label _dashboardScoreBadge = new();
    private readonly Label _homeStatusIcon = new();
    private readonly Label _dashboardBindings = new();
    private readonly Label _dashboardFindings = new();
    private readonly Label _dashboardRenewals = new();
    private readonly Label _dashboardCertificates = new();
    private readonly Label _dashboardActivity = new();
    private readonly LinkLabel _lastCheckDeltaLink = new()
    {
        AutoSize = true,
        Visible = false,
        Margin = new Padding(14, 9, 4, 4),
        Font = new Font("Segoe UI", 9.5f),
        LinkBehavior = LinkBehavior.HoverUnderline
    };
    private readonly LinkLabel _autoScheduleLink = new()
    {
        AutoSize = true,
        Visible = false,
        Margin = new Padding(14, 9, 4, 4),
        Font = new Font("Segoe UI", 9.5f),
        LinkBehavior = LinkBehavior.HoverUnderline
    };
    private bool _autoScheduleQueried;
    private int _lastCheckDeltaCount;
    private string _lastCheckDeltaText = "";
    private string _lastCheckPreviousPath = "";
    private readonly TableLayoutPanel _dashboardPatchCard = new();
    private readonly Label _dashboardPatchDescription = new();
    private readonly Label _dashboardPatchStatus = new();
    private readonly Button _dashboardPatchCta = new() { Text = "Check IIS Security Patches" };

    private readonly Panel _dashboardHealthBanner = new()
    {
        Dock = DockStyle.Fill,
        AutoSize = true,
        AutoSizeMode = AutoSizeMode.GrowAndShrink,
        Padding = new Padding(12, 16, 16, 16),
        Margin = new Padding(2, 0, 2, 14),
        BackColor = Color.FromArgb(241, 245, 249)
    };
    private readonly TableLayoutPanel _bannerGrid = new()
    {
        Dock = DockStyle.Fill,
        AutoSize = true,
        AutoSizeMode = AutoSizeMode.GrowAndShrink,
        ColumnCount = 3,
        RowCount = 1,
        Margin = Padding.Empty,
        Padding = Padding.Empty
    };
    private readonly Panel _dashboardHealthAccent = new()
    {
        Dock = DockStyle.Left,
        Width = 8,
        BackColor = Color.FromArgb(59, 130, 246)
    };
    private readonly Label _dashboardCcs = new();
    private readonly Button _dashboardHeroCta = new() { Visible = false };
    private Action? _dashboardHeroAction;

    private readonly FlowLayoutPanel _websiteCardsFlow = new()
    {
        Dock = DockStyle.Top,
        AutoSize = true,
        AutoSizeMode = AutoSizeMode.GrowAndShrink,
        WrapContents = true,
        Margin = new Padding(0, 2, 0, 14),
        BackColor = Color.White
    };

    private readonly DataGridView _dashboardQueue = new();
    private readonly Label _dashboardQueueEmpty = new()
    {
        AutoSize = true,
        ForeColor = Color.FromArgb(22, 101, 52),
        Padding = new Padding(8, 10, 8, 10),
        Visible = false
    };
    private readonly Button _homeDetailsToggle = new() { Text = "Show IT details & full list \u25BE" };
    private readonly Panel _homeDetailsPanel = new()
    {
        Dock = DockStyle.Top,
        AutoSize = true,
        AutoSizeMode = AutoSizeMode.GrowAndShrink,
        Visible = false,
        BackColor = Color.White
    };

    private Control BuildHomeTab()
    {
        var title = new Label
        {
            Text = "Your Websites & Safety Check",
            UseMnemonic = false,
            AutoSize = true,
            Font = new Font("Segoe UI", 22f, FontStyle.Bold),
            ForeColor = Color.FromArgb(15, 23, 42),
            Margin = new Padding(22, 14, 2, 2)
        };
        var intro = new Label
        {
            Text = "Green means your website is safe. Yellow or red means click the button on that card to fix it. Nothing changes until you say yes, and a backup copy is saved automatically.",
            AutoSize = true,
            MaximumSize = new Size(980, 0),
            Font = new Font("Segoe UI", 10.5f),
            ForeColor = Color.FromArgb(71, 85, 105),
            Margin = new Padding(22, 0, 2, 10)
        };
        var headerPanel = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1,
            BackColor = Color.White
        };
        headerPanel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        headerPanel.Controls.Add(title, 0, 0);
        headerPanel.Controls.Add(intro, 0, 1);

        var scroll = new HomeScrollPanel { Dock = DockStyle.Fill, AutoScroll = true, BackColor = Color.White };
        var content = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1,
            Padding = new Padding(22, 8, 22, 20),
            BackColor = Color.White
        };
        content.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        scroll.Resize += (_, _) => content.Width = Math.Max(scroll.ClientSize.Width - 20, 720);

        // 1. Primary Verdict Banner (FIRST thing visible!)
        _homeStatusIcon.AutoSize = false;
        _homeStatusIcon.Dock = DockStyle.Fill;
        _homeStatusIcon.Width = 68;
        _homeStatusIcon.TextAlign = ContentAlignment.MiddleCenter;
        _homeStatusIcon.Font = new Font("Segoe UI Symbol", 26f, FontStyle.Bold);
        _homeStatusIcon.ForeColor = Color.FromArgb(59, 130, 246);
        _homeStatusIcon.Text = "\u22EF";
        _homeStatusIcon.AccessibleName = "Server status icon";

        _dashboardHealth.AutoSize = true;
        _dashboardHealth.Dock = DockStyle.None;
        _dashboardHealth.Anchor = AnchorStyles.Left;
        _dashboardHealth.Padding = new Padding(8, 4, 12, 4);
        _dashboardHealth.Font = new Font("Segoe UI", 15f, FontStyle.Bold);
        _dashboardHealth.ForeColor = Color.FromArgb(15, 23, 42);
        _dashboardHealth.AccessibleName = "Server health summary";
        _dashboardHealth.Text = "Checking your websites. Please wait…";
        _dashboardHealth.TextAlign = ContentAlignment.MiddleLeft;

        _dashboardHeroCta.AutoSize = false;
        _dashboardHeroCta.Width = 230;
        _dashboardHeroCta.Height = 48;
        _dashboardHeroCta.MinimumSize = new Size(230, 48);
        _dashboardHeroCta.Anchor = AnchorStyles.Right;
        _dashboardHeroCta.Font = new Font("Segoe UI", 10.5f, FontStyle.Bold);
        _dashboardHeroCta.Margin = new Padding(10, 4, 4, 4);
        _dashboardHeroCta.TextAlign = ContentAlignment.MiddleCenter;
        _dashboardHeroCta.Click += (_, _) => _dashboardHeroAction?.Invoke();

        _dashboardScoreBadge.AutoSize = true;
        _dashboardScoreBadge.Font = new Font("Segoe UI", 10.5f, FontStyle.Bold);
        _dashboardScoreBadge.Padding = new Padding(10, 6, 10, 6);
        _dashboardScoreBadge.Margin = new Padding(8, 4, 4, 4);
        _dashboardScoreBadge.Anchor = AnchorStyles.Right;
        _dashboardScoreBadge.Visible = false;

        _bannerGrid.ColumnCount = 4;
        _bannerGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, HealthIconColumnWidth));
        _bannerGrid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        _bannerGrid.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        _bannerGrid.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        _bannerGrid.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        _bannerGrid.Controls.Add(_homeStatusIcon, 0, 0);
        _bannerGrid.Controls.Add(_dashboardHealth, 1, 0);
        _bannerGrid.Controls.Add(_dashboardScoreBadge, 2, 0);
        _bannerGrid.Controls.Add(_dashboardHeroCta, 3, 0);
        _bannerGrid.Resize += (_, _) => FitHealthText();
        _dashboardHealthBanner.Controls.Add(_bannerGrid);
        _dashboardHealthBanner.Controls.Add(_dashboardHealthAccent);

        // 2. Visual Website Cards Section
        var sitesHeading = new Label
        {
            Text = "Your websites at a glance",
            AutoSize = true,
            UseMnemonic = false,
            Font = new Font("Segoe UI", 14f, FontStyle.Bold),
            ForeColor = Color.FromArgb(15, 23, 42),
            Margin = new Padding(2, 4, 2, 4)
        };

        // 3. Three Simple Guided Actions
        var tasksHeading = new Label
        {
            Text = "What would you like to do?",
            AutoSize = true,
            UseMnemonic = false,
            Font = new Font("Segoe UI", 14f, FontStyle.Bold),
            ForeColor = Color.FromArgb(15, 23, 42),
            Margin = new Padding(2, 8, 2, 4)
        };
        var workflows = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            WrapContents = true,
            Margin = new Padding(0, 2, 0, 12),
            BackColor = Color.White
        };
        workflows.Controls.Add(CreateDashboardWorkflow(
            "1. Add a Certificate (3 Easy Steps)",
            "Have a certificate file (.pfx) or need a test certificate? Pick the file, choose your website, and let MICRO do the rest.",
            "Start 3-Step Wizard\u2026",
            () => OpenEasyCertificateWizard(),
            primary: true));
        workflows.Controls.Add(CreateDashboardWorkflow(
            "2. Fix a Problem Step by Step",
            "Not sure what is wrong with a website? Pick it from a simple list and follow plain instructions.",
            "Fix a Problem\u2026",
            OpenGuidedAssistant));
        workflows.Controls.Add(CreateDashboardWorkflow(
            "3. Undo My Last Change",
            "Changed something and want the old certificate back? Put back any saved backup safely in one click.",
            "Undo a Change\u2026",
            () => _tabs.SelectedTab = _backupTab));
        workflows.Controls.Add(CreateDashboardWorkflow(
            "4. Get a Free Let's Encrypt Cert",
            "Prove domain ownership on port 80, download a free browser-trusted certificate, and attach it automatically.",
            "Get Free Cert (ACME)\u2026",
            () => OpenAcmeDialog()));
        workflows.Controls.Add(CreateDashboardWorkflow(
            "5. Check Internet & Firewall",
            "Verify public DNS IP matching, Windows Firewall inbound port rules, and live external TLS reachability.",
            "Check Reachability\u2026",
            OpenExternalReachabilityCheck));
        workflows.Controls.Add(CreateDashboardWorkflow(
            "6. Protect This Server",
            "Apply modern TLS security protocols plus safe CIS IIS hardening settings together with automatic backup.",
            "Apply Security Pack\u2026",
            OpenServerSafetyPreset));
        workflows.Controls.Add(CreateDashboardWorkflow(
            "7. Download PDF Audit Report",
            "Create a shareable multi-page PDF showing your Health Score, CVE patches, problems found, and step-by-step fix instructions.",
            "Save PDF Report\u2026",
            ExportPdfReport));
        workflows.Controls.Add(CreateDashboardWorkflow(
            "8. Fix All Safe Problems Automatically",
            "Scan private-key permissions, HTTP.sys mappings, plain HTTP redirects, expired certs, and safe CIS defaults in one guided run.",
            "Auto-Pilot Fix\u2026",
            OpenBatchFixWizard));

        // 1. MAIN FEATURE Hero Card: IIS Security Patches right at the front of Home
        _dashboardPatchCard.Dock = DockStyle.Top;
        _dashboardPatchCard.AutoSize = true;
        _dashboardPatchCard.AutoSizeMode = AutoSizeMode.GrowAndShrink;
        _dashboardPatchCard.ColumnCount = 2;
        _dashboardPatchCard.RowCount = 1;
        _dashboardPatchCard.Padding = new Padding(20, 16, 20, 16);
        _dashboardPatchCard.Margin = new Padding(2, 0, 2, 12);
        _dashboardPatchCard.BackColor = GridHelper.PrimaryAccent;
        _dashboardPatchCard.CellBorderStyle = TableLayoutPanelCellBorderStyle.None;
        _dashboardPatchCard.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        _dashboardPatchCard.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        _dashboardPatchCard.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var patchText = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1,
            RowCount = 4,
            Margin = Padding.Empty
        };
        patchText.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        patchText.Controls.Add(new Label
        {
            Text = "MAIN FEATURE",
            UseMnemonic = false,
            AutoSize = true,
            Font = new Font("Segoe UI", 9f, FontStyle.Bold),
            ForeColor = Color.FromArgb(191, 219, 254),
            Margin = new Padding(0, 0, 0, 2)
        }, 0, 0);
        patchText.Controls.Add(new Label
        {
            Text = "IIS Security Patches",
            UseMnemonic = false,
            AutoSize = true,
            Font = new Font("Segoe UI", 18f, FontStyle.Bold),
            ForeColor = Color.White,
            Margin = new Padding(0, 0, 0, 4)
        }, 0, 1);
        _dashboardPatchDescription.Text = "Check in one click whether this web server has the latest Windows security fixes. Read-only — nothing is changed.";
        _dashboardPatchDescription.UseMnemonic = false;
        _dashboardPatchDescription.AutoSize = true;
        _dashboardPatchDescription.Font = new Font("Segoe UI", 10.5f);
        _dashboardPatchDescription.ForeColor = Color.FromArgb(239, 246, 255);
        _dashboardPatchDescription.Margin = new Padding(0, 0, 0, 6);
        patchText.Controls.Add(_dashboardPatchDescription, 0, 2);
        _dashboardPatchStatus.AutoSize = true;
        _dashboardPatchStatus.UseMnemonic = false;
        _dashboardPatchStatus.Font = new Font("Segoe UI", 10f, FontStyle.Bold);
        _dashboardPatchStatus.ForeColor = Color.White;
        _dashboardPatchStatus.AccessibleName = "IIS Security Patches status";
        _dashboardPatchStatus.Text = "Checking update status…";
        _dashboardPatchStatus.Margin = Padding.Empty;
        patchText.Controls.Add(_dashboardPatchStatus, 0, 3);

        _dashboardPatchCta.AccessibleName = "Check IIS Security Patches";
        _dashboardPatchCta.AccessibleDescription = "Open the IIS security patch check.";
        GridHelper.StylePrimaryButton(_dashboardPatchCta, minWidth: 280);
        _dashboardPatchCta.AutoSize = false;
        _dashboardPatchCta.MinimumSize = new Size(280, 50);
        _dashboardPatchCta.Size = new Size(280, 50);
        _dashboardPatchCta.Anchor = AnchorStyles.Right;
        _dashboardPatchCta.Margin = new Padding(16, 4, 2, 4);
        _dashboardPatchCta.BackColor = Color.White;
        _dashboardPatchCta.ForeColor = GridHelper.PrimaryAccent;
        _dashboardPatchCta.FlatAppearance.BorderColor = Color.White;
        _dashboardPatchCta.FlatAppearance.MouseOverBackColor = Color.FromArgb(219, 234, 254);
        _dashboardPatchCta.Font = new Font("Segoe UI", 11f, FontStyle.Bold);
        _dashboardPatchCta.TextAlign = ContentAlignment.MiddleCenter;
        _dashboardPatchCta.Click += (_, _) => OpenIisPatchCheck();

        _dashboardPatchCard.Controls.Add(patchText, 0, 0);
        _dashboardPatchCard.Controls.Add(_dashboardPatchCta, 1, 0);
        _dashboardPatchCard.Resize += (_, _) => FitPatchFeatureText();

        // 5. Collapsible IT Details + Technical Queue (hidden by default so grandma stays calm)
        GridHelper.StyleButton(_homeDetailsToggle, minWidth: 250);
        _homeDetailsToggle.AutoSize = true;
        _homeDetailsToggle.MinimumSize = new Size(250, 36);
        _homeDetailsToggle.TextAlign = ContentAlignment.MiddleLeft;
        _homeDetailsToggle.Click += (_, _) =>
        {
            _homeDetailsPanel.Visible = !_homeDetailsPanel.Visible;
            _homeDetailsToggle.Text = _homeDetailsPanel.Visible
                ? "Hide IT details & full list \u25B4"
                : "Show IT details & full list \u25BE";
        };
        _lastCheckDeltaLink.LinkClicked += (_, _) => OpenLastCheckDelta();
        _autoScheduleLink.LinkClicked += (_, _) => OpenScheduledAuditDialog();
        var detailsToggleRow = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            WrapContents = true,
            BackColor = Color.White,
            Margin = new Padding(0, 4, 0, 4)
        };
        detailsToggleRow.Controls.Add(_homeDetailsToggle);
        detailsToggleRow.Controls.Add(_lastCheckDeltaLink);
        detailsToggleRow.Controls.Add(_autoScheduleLink);

        var metrics = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            WrapContents = true,
            Margin = new Padding(0, 6, 0, 8),
            BackColor = Color.White
        };
        metrics.Controls.Add(CreateDashboardMetric("Secure websites", _dashboardBindings, Color.FromArgb(37, 99, 235), () => _tabs.SelectedTab = _bindTab));
        metrics.Controls.Add(CreateDashboardMetric("Things to check", _dashboardFindings, Color.FromArgb(220, 38, 38), ShowHealthFindings));
        metrics.Controls.Add(CreateDashboardMetric("Certificates to renew", _dashboardRenewals, Color.FromArgb(217, 119, 6), () => _tabs.SelectedTab = _renewalTab));
        metrics.Controls.Add(CreateDashboardMetric("Certificates on this server", _dashboardCertificates, Color.FromArgb(15, 118, 110), () => _tabs.SelectedTab = _certTab));
        metrics.Controls.Add(CreateDashboardMetric("Shared certificate folder", _dashboardCcs, Color.FromArgb(79, 70, 229), () => _tabs.SelectedTab = _ccsTab));

        _dashboardQueue.Height = 190;
        _dashboardQueue.Dock = DockStyle.Top;
        _dashboardQueue.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.DisplayedCells;
        _dashboardQueue.RowTemplate.Height = 34;
        GridHelper.ConfigureAppearance(_dashboardQueue);
        GridHelper.AttachRowTone<HealthFinding>(_dashboardQueue, f =>
            f.Severity.Equals("Critical", StringComparison.OrdinalIgnoreCase) ? RowTone.Bad
            : f.Severity.Equals("Warning", StringComparison.OrdinalIgnoreCase) ? RowTone.Warn
            : RowTone.Normal);
        GridHelper.AttachEmptyState(_dashboardQueue, () => "Nothing to show here yet.");
        _dashboardQueue.DataBindingComplete += (_, _) =>
        {
            foreach (DataGridViewColumn col in _dashboardQueue.Columns)
            {
                col.HeaderText = col.Name switch
                {
                    "Severity" => "Urgency",
                    "Category" => "Problem type",
                    "Target" => "Where",
                    "Message" => "Details",
                    "ActionLabel" => "Next step",
                    _ => col.HeaderText
                };
                if (col.Name == "SuppressionText")
                    col.Visible = false;
            }
        };
        _dashboardQueue.CellFormatting += (_, e) =>
        {
            if (e.ColumnIndex < 0 || e.ColumnIndex >= _dashboardQueue.Columns.Count)
                return;
            if (_dashboardQueue.Columns[e.ColumnIndex].Name != "Severity" || e.Value is not string severity)
                return;
            e.Value = severity.Equals("Critical", StringComparison.OrdinalIgnoreCase) ? "Fix now"
                : severity.Equals("Warning", StringComparison.OrdinalIgnoreCase) ? "Soon"
                : "Info";
            e.FormattingApplied = true;
        };
        _dashboardQueue.CellDoubleClick += (_, e) =>
        {
            if (e.RowIndex >= 0 && _dashboardQueue.Rows[e.RowIndex].DataBoundItem is HealthFinding finding)
                ExecuteFindingAction(finding, runRemediation: false);
        };

        var queueShowBtn = new Button { Text = "Show this problem", Enabled = false };
        var queueFixBtn = new Button { Text = "Fix this problem\u2026", Enabled = false };
        var queueAllBtn = new Button { Text = "See all problems\u2026" };
        queueShowBtn.Click += (_, _) =>
        {
            if (_dashboardQueue.CurrentRow?.DataBoundItem is HealthFinding f)
                ExecuteFindingAction(f, runRemediation: false);
        };
        queueFixBtn.Click += (_, _) =>
        {
            if (_dashboardQueue.CurrentRow?.DataBoundItem is HealthFinding f)
                ExecuteFindingAction(f, runRemediation: true);
        };
        queueAllBtn.Click += (_, _) => ShowHealthFindings();
        void SyncQueueButtons()
        {
            var hasRow = _dashboardQueue.Visible && _dashboardQueue.CurrentRow?.DataBoundItem is HealthFinding;
            queueShowBtn.Enabled = hasRow;
            queueFixBtn.Enabled = hasRow &&
                _dashboardQueue.CurrentRow?.DataBoundItem is HealthFinding hf &&
                hf.ActionKind is not (FindingActionKind.None or FindingActionKind.OpenHttpCoverage
                    or FindingActionKind.HardenTls or FindingActionKind.OpenCisChecklist
                    or FindingActionKind.OpenIisPatchCheck);
        }
        _dashboardQueue.SelectionChanged += (_, _) => SyncQueueButtons();
        _dashboardQueue.DataSourceChanged += (_, _) => SyncQueueButtons();
        GridHelper.StyleButton(queueShowBtn, minWidth: 135);
        GridHelper.StylePrimaryButton(queueFixBtn, minWidth: 155);
        GridHelper.StyleButton(queueAllBtn, minWidth: 135);

        var queueBar = GridHelper.CreateCaptionActionBar(
            new Label { Text = "Detailed problem queue", AutoSize = true, Font = new Font("Segoe UI", 10.5f, FontStyle.Bold) },
            DockStyle.Top,
            shaded: false,
            queueAllBtn,
            queueShowBtn,
            queueFixBtn);

        _dashboardActivity.AutoSize = true;
        _dashboardActivity.MaximumSize = new Size(980, 0);
        _dashboardActivity.ForeColor = Color.FromArgb(71, 85, 105);
        _dashboardActivity.Font = new Font("Segoe UI", 9f);
        _dashboardActivity.Text = "Waiting to look at your websites…";
        _status.TextChanged += (_, _) => _dashboardActivity.Text = _status.Text;

        var detailsLayout = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1,
            Padding = new Padding(4, 6, 4, 4)
        };
        detailsLayout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        detailsLayout.Controls.Add(metrics, 0, 0);
        detailsLayout.Controls.Add(queueBar, 0, 1);
        detailsLayout.Controls.Add(_dashboardQueue, 0, 2);
        detailsLayout.Controls.Add(_dashboardQueueEmpty, 0, 3);
        detailsLayout.Controls.Add(GridHelper.CreateColorLegendBar(), 0, 4);
        detailsLayout.Controls.Add(_dashboardActivity, 0, 5);
        _homeDetailsPanel.Controls.Add(detailsLayout);

        content.RowCount = 8;
        for (var i = 0; i < 8; i++)
            content.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        content.Controls.Add(_dashboardPatchCard, 0, 0);
        content.Controls.Add(_dashboardHealthBanner, 0, 1);
        content.Controls.Add(sitesHeading, 0, 2);
        content.Controls.Add(_websiteCardsFlow, 0, 3);
        content.Controls.Add(tasksHeading, 0, 4);
        content.Controls.Add(workflows, 0, 5);
        content.Controls.Add(detailsToggleRow, 0, 6);
        content.Controls.Add(_homeDetailsPanel, 0, 7);

        scroll.Controls.Add(content);
        var root = new Panel { Dock = DockStyle.Fill, BackColor = Color.White };
        root.Controls.Add(scroll);
        root.Controls.Add(headerPanel);
        return root;
    }

    private void UpdateDashboard()
    {
        _dashboardBindings.Text = !_hasCompletedDiscovery ? "Checking…"
            : _iisDiscoveryAvailable ? _bindingRows.Count.ToString("N0")
            : "Not available";

        var activeFindings = _detailedFindings.Where(f => !f.SuppressionActive).ToList();
        var criticalCount = activeFindings.Count(f => f.Severity.Equals("Critical", StringComparison.OrdinalIgnoreCase));
        var warningCount = activeFindings.Count(f => f.Severity.Equals("Warning", StringComparison.OrdinalIgnoreCase));
        _dashboardFindings.Text = !_hasCompletedDiscovery ? "Checking…"
            : _iisDiscoveryAvailable && _httpSysLatest.Succeeded ? $"{criticalCount:N0} urgent, {warningCount:N0} to look at"
            : activeFindings.Count > 0 ? $"{activeFindings.Count:N0} (partly checked)"
            : "Not checked yet";

        var dueRenewals = _renewalRows.Count(r => r.SortRank is 0 or 1);
        _dashboardRenewals.Text = !_hasCompletedDiscovery ? "Checking…"
            : _iisDiscoveryAvailable ? dueRenewals.ToString("N0")
            : "Not available";

        var expiredCertificates = _certRows.Count(c => c.IsExpired);
        _dashboardCertificates.Text = !_hasCompletedDiscovery ? "Checking…"
            : _certificateInventoryAvailable ? $"{_certRows.Count:N0} ({expiredCertificates:N0} expired)"
            : "Not available";

        _dashboardCcs.Text = !_hasCompletedDiscovery ? "Checking…"
            : _ccsLatest.Availability switch
            {
                CcsAvailability.Enabled => $"On ({_ccsFileRows.Count} files)",
                CcsAvailability.Disabled => "Off",
                CcsAvailability.IisUnavailable => "Not available",
                _ => "Unknown"
            };

        if (_demoMode)
        {
            SetHealthBanner("DEMO MODE — Practicing with sample websites (no changes will be made to this computer).", Color.FromArgb(146, 64, 14), Color.FromArgb(255, 251, 235), Color.FromArgb(217, 119, 6), "\u2605", "Exit Demo Mode", ToggleDemoMode);
        }
        else if (!_hasCompletedDiscovery || _refreshing)
        {
            SetHealthBanner("Checking your websites. Please wait…", Color.FromArgb(15, 23, 42), Color.FromArgb(241, 245, 249), Color.FromArgb(59, 130, 246), "\u22EF", null, null);
        }
        else if (_iisInstallationStatus == IisInstallationStatus.NotInstalled)
        {
            SetHealthBanner("IIS (the web server) is not installed on this computer yet, so there are no websites to check.", Color.FromArgb(153, 27, 27), Color.FromArgb(254, 242, 242), Color.FromArgb(220, 38, 38), "\u2715", "Run a check", RunReadinessCheck);
        }
        else if (!_iisDiscoveryAvailable || !_certificateInventoryAvailable)
        {
            SetHealthBanner("MICRO needs Administrator permission to read your websites.", Color.FromArgb(153, 27, 27), Color.FromArgb(254, 242, 242), Color.FromArgb(220, 38, 38), "\u2715", IsAdministrator() ? "Run a check" : "Unlock (Restart as admin)", IsAdministrator() ? RunReadinessCheck : RelaunchAsAdministrator);
        }
        else if (!_httpSysLatest.Succeeded)
        {
            SetHealthBanner("MICRO could not read one part of Windows. Run a check to see why.", Color.FromArgb(146, 64, 14), Color.FromArgb(255, 251, 235), Color.FromArgb(217, 119, 6), "!", "Run a check", RunReadinessCheck);
        }
        else if (criticalCount > 0)
        {
            SetHealthBanner($"Needs your help — {criticalCount:N0} problem(s) should be fixed so visitors stay safe.", Color.FromArgb(153, 27, 27), Color.FromArgb(254, 242, 242), Color.FromArgb(220, 38, 38), "\u2715", "Fix a problem now\u2026", OpenGuidedAssistant);
        }
        else if (warningCount > 0)
        {
            SetHealthBanner($"Almost good — {warningCount:N0} thing(s) need attention soon.", Color.FromArgb(146, 64, 14), Color.FromArgb(255, 251, 235), Color.FromArgb(217, 119, 6), "!", "See what to do", ShowHealthFindings);
        }
        else
        {
            SetHealthBanner("All good — your websites look safe and working.", Color.FromArgb(22, 101, 52), Color.FromArgb(236, 253, 245), Color.FromArgb(22, 163, 74), "\u2713", "Test websites live", VerifyTlsAll);
        }

        UpdateScoreBadge(criticalCount, warningCount, dueRenewals);

        RebuildWebsiteCards();

        var priority = _detailedFindings
            .Where(f => !f.SuppressionActive && !f.Severity.Equals("Info", StringComparison.OrdinalIgnoreCase))
            .OrderBy(f => f.Severity.Equals("Critical", StringComparison.OrdinalIgnoreCase) ? 0 : 1)
            .ThenBy(f => f.Category, StringComparer.OrdinalIgnoreCase)
            .Take(25)
            .ToList();

        GridHelper.Bind(_dashboardQueue, priority);
        _dashboardQueue.Visible = priority.Count > 0;
        _dashboardQueueEmpty.Visible = _hasCompletedDiscovery && priority.Count == 0;
        _dashboardQueueEmpty.Text = !_iisDiscoveryAvailable
            ? "MICRO has not looked at the websites yet. Click 'Check websites' at the top, or unlock as admin."
            : _detailedFindings.Count > 0
                ? $"Nothing urgent. {_detailedFindings.Count} informational note(s) are under 'Problems'."
                : "Nothing needs your attention. Everything checked looks fine.";

        UpdatePatchFeature();

        if (!string.IsNullOrWhiteSpace(_lastCheckDeltaText) && !_demoMode)
        {
            _lastCheckDeltaLink.Text = _lastCheckDeltaText;
            _lastCheckDeltaLink.LinkColor = _lastCheckDeltaCount > 0 ? Color.FromArgb(180, 83, 9) : Color.FromArgb(22, 101, 52);
            _lastCheckDeltaLink.LinkArea = _lastCheckDeltaCount > 0 ? new LinkArea(0, _lastCheckDeltaText.Length) : new LinkArea(0, 0);
            _lastCheckDeltaLink.Visible = true;
        }
        else
        {
            _lastCheckDeltaLink.Visible = false;
        }

        if (_hasCompletedDiscovery && !_autoScheduleQueried && !_demoMode)
        {
            _autoScheduleQueried = true;
            RefreshAutoSchedulePillAsync();
        }
    }

    private async void RefreshAutoSchedulePillAsync()
    {
        try
        {
            var status = await Task.Run(() => new ScheduledTaskService().Inspect());
            if (IsDisposed) return;

            if (!string.IsNullOrWhiteSpace(status.Error))
            {
                _autoScheduleLink.Visible = false;
                return;
            }

            if (status.Exists && status.Enabled)
            {
                var parsed = ScheduledTaskService.ParseAuditArguments(status.ArgumentsDisplay);
                var acmeNote = parsed.AutoRenewAcme ? " + ACME auto-renew" : "";
                _autoScheduleLink.Text = $"Daily auto-checks: ON ({status.Hour:00}:{status.Minute:00}{acmeNote})";
                _autoScheduleLink.LinkColor = Color.FromArgb(22, 101, 52);
            }
            else
            {
                _autoScheduleLink.Text = "Daily auto-checks: OFF \u2014 Turn on\u2026";
                _autoScheduleLink.LinkColor = Color.FromArgb(37, 99, 235);
            }
            _autoScheduleLink.LinkArea = new LinkArea(0, _autoScheduleLink.Text.Length);
            _autoScheduleLink.Visible = true;
        }
        catch
        {
            // Leave hidden if Task Scheduler COM cannot be queried.
        }
    }

    private void OpenLastCheckDelta()
    {
        if (_lastCheckDeltaCount <= 0 || string.IsNullOrWhiteSpace(_lastCheckPreviousPath) || !File.Exists(_lastCheckPreviousPath))
            return;

        using var dlg = new BaselineDriftDialog(
            () => new BaselineCurrentState(_bindingRows, _plainHttpRows, _rawMappings, _ccsLatest),
            new BaselineService(_lastCheckPreviousPath));
        dlg.ShowDialog(this);
    }

    private void RebuildWebsiteCards()
    {
        if (_websiteCardsFlow.IsDisposed) return;

        _websiteCardsFlow.SuspendLayout();
        try
        {
            foreach (Control old in _websiteCardsFlow.Controls)
                old.Dispose();
            _websiteCardsFlow.Controls.Clear();

            if (!_hasCompletedDiscovery)
            {
                _websiteCardsFlow.Controls.Add(CreateEmptyWebsiteCard(
                    "Looking for websites…",
                    "Please wait a moment while MICRO checks this computer.",
                    null,
                    null));
                return;
            }

            if (!_demoMode && _iisInstallationStatus == IisInstallationStatus.NotInstalled)
            {
                _websiteCardsFlow.Controls.Add(CreateEmptyWebsiteCard(
                    "No web server found on this computer",
                    "IIS is not installed here, so there are no websites to manage yet.",
                    "Run system check",
                    RunReadinessCheck));
                _websiteCardsFlow.Controls.Add(CreateEmptyWebsiteCard(
                    "Want to see how MICRO works?",
                    "Load realistic sample websites (safe, expiring, expired, and plain HTTP) to practice without touching any server.",
                    "Try Demo Mode",
                    ToggleDemoMode));
                return;
            }

            if (!_demoMode && !_iisDiscoveryAvailable)
            {
                _websiteCardsFlow.Controls.Add(CreateEmptyWebsiteCard(
                    "Permission needed to see websites",
                    "Click the button below and choose Yes when Windows asks, so MICRO can load your websites.",
                    IsAdministrator() ? "Check again" : "Unlock (Restart as admin)",
                    IsAdministrator() ? RefreshData : RelaunchAsAdministrator));
                _websiteCardsFlow.Controls.Add(CreateEmptyWebsiteCard(
                    "Want to explore safely first?",
                    "Try sample websites in Demo Mode while un-elevated.",
                    "Try Demo Mode",
                    ToggleDemoMode));
                return;
            }

            var ordered = _bindingRows
                .OrderBy(b => IisService.IsBindingCritical(b) ? 0 : IisService.IsBindingWarning(b) ? 1 : 2)
                .ThenBy(b => b.SiteName, StringComparer.OrdinalIgnoreCase)
                .ToList();

            var plainHttpOnly = _coverageRows
                .Where(r => r.Assessment.Equals("No HTTPS", StringComparison.OrdinalIgnoreCase))
                .GroupBy(r => $"{r.SiteName}|{r.HostName}", StringComparer.OrdinalIgnoreCase)
                .Select(g => g.First())
                .ToList();

            if (ordered.Count == 0 && plainHttpOnly.Count == 0)
            {
                _websiteCardsFlow.Controls.Add(CreateEmptyWebsiteCard(
                    "No secure websites added yet",
                    "Add a secure website or put a certificate file on an existing site in 3 easy steps.",
                    "Add a Certificate…",
                    () => OpenEasyCertificateWizard()));
                return;
            }

            var cardSlots = 7;
            var shownBindings = ordered.Take(cardSlots).ToList();
            foreach (var binding in shownBindings)
                _websiteCardsFlow.Controls.Add(CreateWebsiteCard(binding));

            var remainingSlots = Math.Max(0, cardSlots - shownBindings.Count);
            foreach (var plain in plainHttpOnly.Take(remainingSlots))
                _websiteCardsFlow.Controls.Add(CreatePlainHttpWebsiteCard(plain));

            var totalItems = ordered.Count + plainHttpOnly.Count;
            var displayedCount = shownBindings.Count + Math.Min(remainingSlots, plainHttpOnly.Count);
            if (totalItems > displayedCount)
            {
                _websiteCardsFlow.Controls.Add(CreateEmptyWebsiteCard(
                    $"+{totalItems - displayedCount} more website(s)",
                    $"You have {ordered.Count} HTTPS and {plainHttpOnly.Count} plain HTTP-only website(s).",
                    "See all websites →",
                    () => _tabs.SelectedTab = _bindTab));
            }
        }
        finally
        {
            _websiteCardsFlow.ResumeLayout(true);
        }
    }

    private Control CreateWebsiteCard(BindingRecord binding)
    {
        var critical = IisService.IsBindingCritical(binding);
        var warn = !critical && IisService.IsBindingWarning(binding);
        var isCcs = (binding.SslFlags & 2) != 0;

        var accent = critical ? Color.FromArgb(220, 38, 38)
            : warn ? Color.FromArgb(217, 119, 6)
            : Color.FromArgb(22, 163, 74);
        var badgeText = critical ? "\u2715  Needs fixing"
            : warn ? "!  Ends soon"
            : "\u2713  Safe & working";
        var badgeBack = critical ? Color.FromArgb(254, 226, 226)
            : warn ? Color.FromArgb(254, 243, 199)
            : Color.FromArgb(220, 252, 231);
        var badgeFore = critical ? Color.FromArgb(153, 27, 27)
            : warn ? Color.FromArgb(146, 64, 14)
            : Color.FromArgb(22, 101, 52);

        var reason = critical || warn
            ? PlainCertificateStatus(binding.CertificateStatus)
            : string.IsNullOrWhiteSpace(binding.CertificateExpiry)
                ? "Certificate is attached"
                : $"Good until {binding.CertificateExpiry}";
        if (!string.IsNullOrWhiteSpace(binding.LiveTls) && !critical && !warn)
            reason += $" • Live: {PlainTlsResult(binding.LiveTls)}";

        var card = new Panel
        {
            Width = 315,
            Height = 162,
            Margin = new Padding(2, 4, 12, 10),
            BackColor = Color.FromArgb(248, 250, 252),
            BorderStyle = BorderStyle.FixedSingle
        };
        var stripe = new Panel { Dock = DockStyle.Left, Width = 6, BackColor = accent };
        var body = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(12, 10, 12, 10),
            ColumnCount = 1,
            RowCount = 4,
            BackColor = Color.FromArgb(248, 250, 252)
        };
        body.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        body.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        body.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        body.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        body.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var badge = new Label
        {
            Text = badgeText,
            AutoSize = true,
            UseMnemonic = false,
            Font = new Font("Segoe UI", 8.5f, FontStyle.Bold),
            ForeColor = badgeFore,
            BackColor = badgeBack,
            Padding = new Padding(7, 2, 7, 2),
            Margin = new Padding(0, 0, 0, 6)
        };

        var title = new Label
        {
            Text = $"{binding.SiteName} — {(string.IsNullOrWhiteSpace(binding.HostName) ? $"port {binding.Port}" : binding.HostName)}",
            AutoEllipsis = true,
            AutoSize = false,
            Width = 276,
            Height = 22,
            UseMnemonic = false,
            Font = new Font("Segoe UI", 10.5f, FontStyle.Bold),
            ForeColor = Color.FromArgb(15, 23, 42),
            Margin = new Padding(0, 0, 0, 4)
        };

        var detail = new Label
        {
            Text = reason,
            AutoSize = true,
            MaximumSize = new Size(276, 40),
            UseMnemonic = false,
            Font = new Font("Segoe UI", 9f),
            ForeColor = Color.FromArgb(71, 85, 105),
            Margin = Padding.Empty
        };

        var btn = new Button
        {
            Text = critical || warn
                ? (isCcs ? "Open Shared Folder…" : "Fix This Website…")
                : "Test Website Now",
            UseMnemonic = false
        };
        if (critical || warn)
            GridHelper.StylePrimaryButton(btn, minWidth: 0);
        else
            GridHelper.StyleButton(btn, minWidth: 0);

        btn.AutoSize = false;
        btn.Dock = DockStyle.Fill;
        btn.Height = 34;
        btn.Click += (_, _) =>
        {
            if (critical || warn)
            {
                if (isCcs)
                    _tabs.SelectedTab = _ccsTab;
                else
                    OpenEasyCertificateWizard(binding);
            }
            else
            {
                RunVerifyTls([binding]);
            }
        };

        body.Controls.Add(badge, 0, 0);
        body.Controls.Add(title, 0, 1);
        body.Controls.Add(detail, 0, 2);
        body.Controls.Add(btn, 0, 3);
        card.Controls.Add(body);
        card.Controls.Add(stripe);
        return card;
    }

    private Control CreatePlainHttpWebsiteCard(PlainHttpEndpointRow plain)
    {
        var card = new Panel
        {
            Width = 315,
            Height = 162,
            Margin = new Padding(2, 4, 12, 10),
            BackColor = Color.FromArgb(248, 250, 252),
            BorderStyle = BorderStyle.FixedSingle
        };
        var stripe = new Panel { Dock = DockStyle.Left, Width = 6, BackColor = Color.FromArgb(217, 119, 6) };
        var body = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(12, 10, 12, 10),
            ColumnCount = 1,
            RowCount = 4,
            BackColor = Color.FromArgb(248, 250, 252)
        };
        body.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        body.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        body.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        body.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        body.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var badge = new Label
        {
            Text = "!  No HTTPS yet",
            AutoSize = true,
            UseMnemonic = false,
            Font = new Font("Segoe UI", 8.5f, FontStyle.Bold),
            ForeColor = Color.FromArgb(146, 64, 14),
            BackColor = Color.FromArgb(254, 243, 199),
            Padding = new Padding(7, 2, 7, 2),
            Margin = new Padding(0, 0, 0, 6)
        };

        var displayHost = string.IsNullOrWhiteSpace(plain.HostName) ? $"port {plain.Port}" : plain.HostName;
        var title = new Label
        {
            Text = $"{plain.SiteName} — {displayHost}",
            AutoEllipsis = true,
            AutoSize = false,
            Width = 276,
            Height = 22,
            UseMnemonic = false,
            Font = new Font("Segoe UI", 10.5f, FontStyle.Bold),
            ForeColor = Color.FromArgb(15, 23, 42),
            Margin = new Padding(0, 0, 0, 4)
        };

        var detail = new Label
        {
            Text = "Only uses unsafe http://. Turn on HTTPS and add a certificate.",
            AutoSize = true,
            MaximumSize = new Size(276, 40),
            UseMnemonic = false,
            Font = new Font("Segoe UI", 9f),
            ForeColor = Color.FromArgb(71, 85, 105),
            Margin = Padding.Empty
        };

        var btn = new Button { Text = "Turn On HTTPS…", UseMnemonic = false };
        GridHelper.StylePrimaryButton(btn, minWidth: 0);
        btn.AutoSize = false;
        btn.Dock = DockStyle.Fill;
        btn.Height = 34;
        btn.Click += (_, _) => AddBinding(plain.SiteName, plain.HostName);

        body.Controls.Add(badge, 0, 0);
        body.Controls.Add(title, 0, 1);
        body.Controls.Add(detail, 0, 2);
        body.Controls.Add(btn, 0, 3);
        card.Controls.Add(body);
        card.Controls.Add(stripe);
        return card;
    }

    private void ToggleDemoMode()
    {
        if (_demoMode)
        {
            _demoMode = false;
            RefreshData();
            return;
        }

        _demoMode = true;
        _hasCompletedDiscovery = true;
        _iisDiscoveryAvailable = true;
        _certificateInventoryAvailable = true;

        var futureDate = DateTime.Now.AddDays(340).ToString("yyyy-MM-dd");
        var soonDate = DateTime.Now.AddDays(11).ToString("yyyy-MM-dd");
        var pastDate = DateTime.Now.AddDays(-19).ToString("yyyy-MM-dd");

        _bindingRows =
        [
            new BindingRecord
            {
                SiteName = "Main Store (Demo)",
                SiteId = 101,
                Protocol = "https",
                BindingInformation = "*:443:shop.demo.local",
                IpAddress = "*",
                Port = 443,
                HostName = "shop.demo.local",
                SslFlags = 1,
                CertificateThumbprint = "AA11BB22CC33DD44EE55FF667788990011223344",
                CertificateStore = "My",
                CertificateSubject = "CN=shop.demo.local",
                CertificateExpiry = futureDate,
                CertificateStatus = "Present",
                LiveTls = "Verified (Tls13)"
            },
            new BindingRecord
            {
                SiteName = "Customer Portal (Demo)",
                SiteId = 102,
                Protocol = "https",
                BindingInformation = "*:443:portal.demo.local",
                IpAddress = "*",
                Port = 443,
                HostName = "portal.demo.local",
                SslFlags = 1,
                CertificateThumbprint = "BB22CC33DD44EE55FF6677889900112233445566",
                CertificateStore = "My",
                CertificateSubject = "CN=portal.demo.local",
                CertificateExpiry = soonDate,
                CertificateStatus = "Expires within 30 days (11 days left)"
            },
            new BindingRecord
            {
                SiteName = "Billing API (Demo)",
                SiteId = 103,
                Protocol = "https",
                BindingInformation = "*:443:pay.demo.local",
                IpAddress = "*",
                Port = 443,
                HostName = "pay.demo.local",
                SslFlags = 1,
                CertificateThumbprint = "CC33DD44EE55FF66778899001122334455667788",
                CertificateStore = "My",
                CertificateSubject = "CN=pay.demo.local",
                CertificateExpiry = pastDate,
                CertificateStatus = "Expired"
            }
        ];

        _coverageRows =
        [
            new PlainHttpEndpointRow
            {
                SiteName = "Company Blog (Demo)",
                Endpoint = "http://blog.demo.local:80",
                HostName = "blog.demo.local",
                Port = 80,
                BindingInformation = "*:80:blog.demo.local",
                SiteHasHttps = false,
                IsLoopback = false,
                LiveCheck = "Serves plain HTTP"
            }
        ];

        _renewalRows = RenewalService.Build(_bindingRows, Array.Empty<CcsBindingResolution>(), Array.Empty<CcsCertificateFile>(), DateTime.Now, _settings.RenewalWindowDays);
        ApplyBindingsFilter();
        ApplyCoverageFilter();
        ApplyRenewalFilter();
        RefreshHealthFindings();
        UpdateDashboard();
        UpdateSidebarBadges();
        _status.Text = "DEMO MODE active — showing sample websites. Click 'Exit Demo Mode' anytime.";
    }

    private static Control CreateEmptyWebsiteCard(string heading, string bodyText, string? buttonText, Action? action)
    {
        var card = new TableLayoutPanel
        {
            Width = 340,
            Height = 162,
            Margin = new Padding(2, 4, 12, 10),
            Padding = new Padding(14),
            BackColor = Color.FromArgb(248, 250, 252),
            CellBorderStyle = TableLayoutPanelCellBorderStyle.Single,
            ColumnCount = 1,
            RowCount = 3
        };
        card.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        card.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        card.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        card.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        card.Controls.Add(new Label
        {
            Text = heading,
            AutoSize = true,
            UseMnemonic = false,
            Font = new Font("Segoe UI", 11f, FontStyle.Bold),
            ForeColor = Color.FromArgb(15, 23, 42),
            Margin = new Padding(0, 0, 0, 4)
        }, 0, 0);

        card.Controls.Add(new Label
        {
            Text = bodyText,
            AutoSize = true,
            MaximumSize = new Size(300, 0),
            UseMnemonic = false,
            Font = new Font("Segoe UI", 9.5f),
            ForeColor = Color.FromArgb(71, 85, 105)
        }, 0, 1);

        if (!string.IsNullOrWhiteSpace(buttonText) && action is not null)
        {
            var btn = new Button { Text = buttonText, UseMnemonic = false };
            GridHelper.StylePrimaryButton(btn, minWidth: 0);
            btn.AutoSize = false;
            btn.Dock = DockStyle.Fill;
            btn.Height = 36;
            btn.Click += (_, _) => action();
            card.Controls.Add(btn, 0, 2);
        }

        return card;
    }

    private void UpdatePatchFeature()
    {
        var patch = _iisPatch.Check();
        var missingSummary = patch.Items
            .Where(item => item.State == IisPatchState.MissingPatch)
            .Select(item => string.IsNullOrEmpty(item.CvssScore) ? item.Cve : $"{item.Cve} (CVSS {item.CvssScore})")
            .ToList();

        _dashboardPatchStatus.Text = missingSummary.Count > 0
            ? $"{patch.Headline} — Missing: {string.Join(", ", missingSummary.Take(3))}"
            : patch.Headline;
    }

    private void FitPatchFeatureText()
    {
        if (_dashboardPatchCard.IsDisposed) return;
        var available = _dashboardPatchCard.ClientSize.Width - _dashboardPatchCta.Width - 68;
        available = Math.Clamp(available, 260, 1400);
        if (_dashboardPatchDescription.MaximumSize.Width == available &&
            _dashboardPatchStatus.MaximumSize.Width == available) return;
        _dashboardPatchDescription.MaximumSize = new Size(available, 0);
        _dashboardPatchStatus.MaximumSize = new Size(available, 0);
    }

    private int ComputeCurrentHealthScore()
    {
        var active = _detailedFindings.Where(f => !f.SuppressionActive).ToList();
        var critical = active.Count(f => f.Severity.Equals("Critical", StringComparison.OrdinalIgnoreCase));
        var warnings = active.Count(f => f.Severity.Equals("Warning", StringComparison.OrdinalIgnoreCase));
        var missingPatches = _iisPatch.Check().MissingCount;
        var dueRenewals = _renewalRows.Count(r => r.Due == "Yes");
        var httpSysIssues = _mappingRows.Count(SslMappingReconciler.IsIssue);
        return PdfReportService.ComputeHealthScore(critical, warnings, missingPatches, dueRenewals, httpSysIssues);
    }

    private void UpdateScoreBadge(int criticalCount, int warningCount, int dueRenewals)
    {
        if (!_hasCompletedDiscovery || (!_demoMode && (!_iisDiscoveryAvailable || _iisInstallationStatus == IisInstallationStatus.NotInstalled)))
        {
            _dashboardScoreBadge.Visible = false;
            return;
        }

        var score = ComputeCurrentHealthScore();
        _dashboardScoreBadge.Text = $"Health Score: {score}/100";
        if (score >= 90)
        {
            _dashboardScoreBadge.BackColor = Color.FromArgb(220, 252, 231);
            _dashboardScoreBadge.ForeColor = Color.FromArgb(22, 101, 52);
        }
        else if (score >= 65)
        {
            _dashboardScoreBadge.BackColor = Color.FromArgb(254, 243, 199);
            _dashboardScoreBadge.ForeColor = Color.FromArgb(146, 64, 14);
        }
        else
        {
            _dashboardScoreBadge.BackColor = Color.FromArgb(254, 226, 226);
            _dashboardScoreBadge.ForeColor = Color.FromArgb(153, 27, 27);
        }
        _dashboardScoreBadge.Visible = true;
    }

    private void OpenBatchFixWizard()
    {
        if (_demoMode)
        {
            Notify("Demo Mode is read-only. Exit Demo Mode to run Auto-Pilot Fix against your live IIS server.", "Demo Mode");
            return;
        }

        IReadOnlyList<CisBenchmarkItem>? cisItems = null;
        try { cisItems = _cisBenchmarks.Inspect(); } catch { /* best-effort */ }

        using var dlg = new BatchFixWizardDialog(
            IsAdministrator(),
            _iis,
            _backup,
            _bindingRows,
            _detailedFindings,
            _certRows,
            _coverageRows,
            cisItems,
            ComputeCurrentHealthScore());

        if (dlg.ShowDialog(this) == DialogResult.OK || dlg.AnyChangeApplied)
            RefreshData();
    }

    private void SetHealthBanner(string text, Color fore, Color back, Color accent, string icon, string? ctaText, Action? ctaAction)
    {
        _dashboardHealth.Text = text;
        _dashboardHealth.ForeColor = fore;
        _dashboardHealthBanner.BackColor = back;
        _dashboardHealthAccent.BackColor = accent;
        _homeStatusIcon.Text = icon;
        _homeStatusIcon.ForeColor = accent;
        _dashboardHeroAction = ctaAction;
        if (!string.IsNullOrWhiteSpace(ctaText) && ctaAction is not null)
        {
            _dashboardHeroCta.Text = ctaText;
            _dashboardHeroCta.Visible = true;
            GridHelper.StylePrimaryButton(_dashboardHeroCta, minWidth: 230);
            _dashboardHeroCta.AutoSize = false;
            _dashboardHeroCta.Width = 230;
            _dashboardHeroCta.Height = 48;
            _dashboardHeroCta.MinimumSize = new Size(230, 48);
        }
        else
        {
            _dashboardHeroCta.Visible = false;
        }
        FitHealthText();
    }

    private const int HealthIconColumnWidth = 68;

    private sealed class HomeScrollPanel : Panel
    {
        protected override Point ScrollToControl(Control activeControl) => DisplayRectangle.Location;
    }

    private void FitHealthText()
    {
        if (_dashboardHealthBanner.IsDisposed || _bannerGrid.IsDisposed) return;
        var available = _bannerGrid.ClientSize.Width - HealthIconColumnWidth - 10 -
                        (_dashboardHeroCta.Visible ? _dashboardHeroCta.Width + 20 : 0);
        available = Math.Clamp(available, 220, 2000);
        if (_dashboardHealth.MaximumSize.Width == available) return;
        _dashboardHealth.MaximumSize = new Size(available, 0);
    }

    private static Control CreateDashboardMetric(string title, Label value, Color accent, Action? onClick = null)
    {
        var card = new Panel
        {
            Width = 215,
            Height = 98,
            Margin = new Padding(4, 4, 8, 8),
            BackColor = Color.FromArgb(248, 250, 252),
            BorderStyle = BorderStyle.FixedSingle,
            Cursor = onClick is not null ? Cursors.Hand : Cursors.Default
        };
        var stripe = new Panel
        {
            Dock = DockStyle.Left,
            Width = 6,
            BackColor = accent
        };
        var inner = new Panel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(12, 10, 10, 10),
            Cursor = onClick is not null ? Cursors.Hand : Cursors.Default
        };
        var heading = new Label
        {
            Text = title,
            Dock = DockStyle.Top,
            AutoSize = true,
            AccessibleName = title,
            Font = new Font("Segoe UI", 9.5f),
            ForeColor = Color.FromArgb(71, 85, 105),
            Cursor = onClick is not null ? Cursors.Hand : Cursors.Default
        };
        value.AccessibleName = title + " summary";
        value.Dock = DockStyle.Bottom;
        value.AutoSize = true;
        value.Font = new Font("Segoe UI", 12f, FontStyle.Bold);
        value.ForeColor = Color.FromArgb(15, 23, 42);
        value.Cursor = onClick is not null ? Cursors.Hand : Cursors.Default;
        if (onClick is not null)
        {
            var baseBack = card.BackColor;
            var hoverBack = Color.FromArgb(239, 246, 255);
            foreach (var c in new Control[] { card, inner, heading, value })
            {
                c.Click += (_, _) => onClick();
                c.MouseEnter += (_, _) => { card.BackColor = hoverBack; inner.BackColor = hoverBack; };
                c.MouseLeave += (_, _) => { card.BackColor = baseBack; inner.BackColor = baseBack; };
            }
        }
        inner.Controls.Add(value);
        inner.Controls.Add(heading);
        card.Controls.Add(inner);
        card.Controls.Add(stripe);
        return card;
    }

    private static Control CreateDashboardWorkflow(string title, string steps, string buttonText, Action action, bool primary = false)
    {
        var card = new TableLayoutPanel
        {
            Width = 326,
            Height = 205,
            AutoSize = false,
            MinimumSize = new Size(326, 205),
            Margin = new Padding(2, 4, 12, 10),
            Padding = new Padding(14),
            BackColor = primary ? Color.FromArgb(239, 246, 255) : Color.FromArgb(248, 250, 252),
            CellBorderStyle = TableLayoutPanelCellBorderStyle.Single,
            ColumnCount = 1,
            RowCount = 3
        };
        card.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        card.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        card.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        card.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        card.Controls.Add(new Label
        {
            Text = title,
            UseMnemonic = false,
            AutoSize = true,
            MaximumSize = new Size(292, 0),
            Font = new Font("Segoe UI", 11.5f, FontStyle.Bold),
            ForeColor = primary ? GridHelper.PrimaryAccent : Color.FromArgb(15, 23, 42),
            Margin = new Padding(2, 2, 2, 6)
        }, 0, 0);
        card.Controls.Add(new Label
        {
            Text = steps,
            UseMnemonic = false,
            AutoSize = true,
            MaximumSize = new Size(292, 0),
            Font = new Font("Segoe UI", 9.5f),
            ForeColor = Color.FromArgb(71, 85, 105),
            Margin = new Padding(2, 0, 2, 10)
        }, 0, 1);
        var button = new Button
        {
            Text = buttonText,
            AccessibleName = buttonText,
            AccessibleDescription = $"Open the {buttonText.ToLowerInvariant()} workflow."
        };
        button.Click += (_, _) => action();
        if (primary)
            GridHelper.StylePrimaryButton(button, minWidth: 0);
        else
            GridHelper.StyleButton(button, minWidth: 0);
        button.AutoSize = false;
        button.Dock = DockStyle.Fill;
        button.Height = 40;
        button.MinimumSize = new Size(0, 40);
        button.Margin = new Padding(2, 4, 2, 2);
        button.TextAlign = ContentAlignment.MiddleCenter;
        card.Controls.Add(button, 0, 2);
        return card;
    }
}
