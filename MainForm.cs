using System.Diagnostics;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;
using MicronIISSSLManager.UI;

namespace MicronIISSSLManager;

public sealed partial class MainForm : Form
{
    private readonly IisService _iis = new();
    private readonly CertificateService _certs = new();
    private readonly HttpSysService _httpSys = new();
    private readonly TlsProbeService _tlsProbe = new();
    private readonly CcsService _ccs = new();
    private readonly CcsAdminService _ccsAdmin = new();
    private RenewalRunService _renewalRuns = new();
    private readonly RenewalHandoffService _renewalHandoff = new();
    private readonly AppSettingsService _settingsService;
    private readonly ReadinessCheckService _readinessCheck = new();
    private readonly CisIisBenchmarkService _cisBenchmarks = new();
    private readonly IisPatchService _iisPatch = new();

    private AppSettings _settings;
    private string _settingsLoadWarning = "";
    private BackupService _backup;
    private CcsFileService _ccsFileService;

    private readonly TabControl _tabs = new() { Dock = DockStyle.Fill, ShowToolTips = true };
    private readonly TabPage _homeTab = new("Home");
    private readonly TabPage _bindTab = new("My websites");
    private readonly TabPage _certTab = new("My certificates");
    private readonly TabPage _mapTab = new("What visitors see");
    private readonly TabPage _ccsTab = new("Shared folder");
    private readonly TabPage _renewalTab = new("Renew certificates");
    private readonly TabPage _backupTab = new("Undo a change");
    private readonly TabPage _farmTab = new("Other servers");
    private readonly TabPage _coverageTab = new("Unsafe web addresses");

    private readonly Dictionary<TabPage, Button> _navButtons = new();
    private readonly Dictionary<TabPage, Label> _navBadges = new();
    private readonly Dictionary<TabPage, TextBox> _tabFilters = new();
    private readonly Button _sidebarAdminBtn = new();

    private readonly ProgressBar _dashboardProgress = new()
    {
        Style = ProgressBarStyle.Marquee,
        MarqueeAnimationSpeed = 24,
        Width = 180,
        Height = 18,
        Visible = false
    };

    private readonly Label _status = new();
    private readonly Button _refresh = new();
    private readonly Button _easyWizardBtn = new();
    private readonly Button _guidedTopBtn = new();
    private readonly Button _import = new();
    private readonly Button _verify = new();
    private readonly Button _healthFindings = new();
    // Kept hidden in the top bar; the smoke test finds it by name and text.
    private readonly Button _cisChecklistBtn = new() { Name = "TopCisChecklistButton" };
    private readonly Button _settingsBtn = new();
    private readonly Button _viewModeBtn = new();
    private readonly Button _relaunchAdmin = new();
    private MenuStrip _menuStrip = null!;
    private Control? _sidebarCertItem;
    private Control? _sidebarAdvancedToggle;
    private IReadOnlyList<Control> _sidebarAdvancedItems = Array.Empty<Control>();
    private FileSystemWatcher? _handoffWatcher;
    private readonly System.Windows.Forms.Timer _handoffDebounce = new() { Interval = 900 };
    private string _pendingHandoffNotice = "";
    private bool _easyMode = true;

    private IReadOnlyList<BindingRecord> _bindingRows = Array.Empty<BindingRecord>();
    private IReadOnlyList<CertificateHygieneRow> _certRows = Array.Empty<CertificateHygieneRow>();
    private IReadOnlyList<SslMappingRow> _mappingRows = Array.Empty<SslMappingRow>();
    private IReadOnlyList<CcsBindingResolution> _ccsRows = Array.Empty<CcsBindingResolution>();
    private IReadOnlyList<CcsCertificateFile> _ccsFileRows = Array.Empty<CcsCertificateFile>();
    private IReadOnlyList<RenewalRow> _renewalRows = Array.Empty<RenewalRow>();
    private RenewalHandoffInventory _handoffInventory = new(RenewalHandoffService.DefaultFolder, false, "", Array.Empty<RenewalHandoffFile>());
    private IReadOnlyList<BindingBackupRecord> _backupRows = Array.Empty<BindingBackupRecord>();
    private IReadOnlyList<CcsBackupRecord> _ccsSnapshotRows = Array.Empty<CcsBackupRecord>();
    private IReadOnlyList<CcsFileBackupRecord> _ccsFileBackupRows = Array.Empty<CcsFileBackupRecord>();
    private IReadOnlyList<FarmBindingRow> _farmRows = Array.Empty<FarmBindingRow>();
    private IReadOnlyList<HealthFinding> _detailedFindings = Array.Empty<HealthFinding>();
    private readonly Dictionary<string, HealthFinding> _protocolFindings = new(StringComparer.OrdinalIgnoreCase);
    private readonly FindingSuppressionService _suppressionService = new();
    private HttpSysSslDiscovery _httpSysLatest = new() { Error = "HTTP.sys mapping discovery has not run yet." };
    private bool _iisDiscoveryAvailable;
    private bool _certificateInventoryAvailable;
    private IisInstallationStatus _iisInstallationStatus = IisInstallationStatus.Unknown;
    private bool _iisPreflightWarningShown;
    private CcsState _ccsLatest = new() { Availability = CcsAvailability.Unconfirmed };
    private readonly Dictionary<string, (TlsProbeResult Result, string ExpectedThumbprint, DateTime ProbedAt)> _probeCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly UiResumeState? _resumeState;

    private bool _demoMode;
    private bool _refreshing;
    private bool _refreshPending;
    private bool _hasCompletedDiscovery;
    private bool _resumeApplied;
    private bool _rollingBack;
    private bool _ccsBusy;
    private bool _probing;
    private bool _farmBusy;
    private bool _siteMigrationBusy;
    private bool _readinessBusy;
    private bool _allowRealExit;
    private NotifyIcon? _trayIcon;
    private RegisteredWaitHandle? _wakeupRegistration;
    private readonly System.Windows.Forms.Timer _trayTimer = new() { Interval = 3_600_000 };

    public MainForm() : this(null, null, null) { }

    internal MainForm(UiResumeState? resumeState, EventWaitHandle? wakeupEvent = null, AppSettingsService? settingsService = null)
    {
        _settingsService = settingsService ?? new AppSettingsService();
        _resumeState = resumeState;
        var settingsLoad = _settingsService.Load();
        _settings = settingsLoad.Settings;
        _settingsLoadWarning = settingsLoad.Error;
        _easyMode = resumeState?.EasyMode ?? _settings.EasyMode;
        GridHelper.HighContrastLargeMode = _settings.AccessibilityLargeHighContrast;
        _backup = new BackupService(_settings.BackupFolder);
        _ccsFileService = new CcsFileService(_backup);

        Text = $"{AppInfo.ProductName} — V{AppInfo.Version}";
        GridHelper.ApplyAppIcon(this);
        Width = 1400;
        Height = 820;
        StartPosition = FormStartPosition.CenterScreen;
        MinimumSize = new Size(1100, 650);
        FormClosing += (_, e) =>
        {
            if (_siteMigrationBusy)
            {
                e.Cancel = true;
                Refuse("Wait for the website migration to finish before closing MicroIIS-Care.", "Website migration in progress");
                return;
            }

            if (_settings.MinimizeToTrayMonitor && !_allowRealExit && e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                ConfigureTrayMonitor();
                Hide();
                _trayIcon?.ShowBalloonTip(3500, AppInfo.ProductName, "Still monitoring certificates & IIS security updates in the tray. Double-click to open or right-click Exit.", ToolTipIcon.Info);
            }
        };

        var top = GridHelper.CreateActionFlowBar(
            DockStyle.Top,
            FlowDirection.LeftToRight,
            ConfigureTopButton(_refresh, "Check websites", (_, _) => RefreshData()),
            ConfigureTopButton(_easyWizardBtn, "Add certificate…", (_, _) => OpenEasyCertificateWizard()),
            ConfigureTopButton(_guidedTopBtn, "Fix a problem…", (_, _) => OpenGuidedAssistant()),
            ConfigureTopButton(_verify, "Test websites live", (_, _) => VerifyTlsAll()),
            ConfigureTopButton(_healthFindings, "Problems (0)", (_, _) => ShowHealthFindings()),
            ConfigureTopButton(_import, "Import PFX…", (_, _) => ImportPfx()),
            ConfigureTopButton(_settingsBtn, "Settings…", (_, _) => OpenSettings()),
            ConfigureTopButton(_viewModeBtn, "Switch to IT Pro View", (_, _) => ToggleViewMode()),
            ConfigureTopButton(_cisChecklistBtn, "CIS IIS Checklist…", (_, _) => OpenCisChecklist()));
        GridHelper.StylePrimaryButton(_refresh, minWidth: 124);
        GridHelper.StylePrimaryButton(_easyWizardBtn, minWidth: 148);
        GridHelper.StyleButton(_guidedTopBtn, minWidth: 132);
        GridHelper.StyleButton(_viewModeBtn, minWidth: 165);
        // The CIS checklist and other advanced actions live in the menus; keep it hidden here.
        _cisChecklistBtn.Visible = false;
        _toolTip.SetToolTip(_refresh, "Check your websites again (F5)");
        _toolTip.SetToolTip(_easyWizardBtn, "Follow 3 easy steps to put a certificate onto a website");
        _toolTip.SetToolTip(_guidedTopBtn, "Pick a website and follow simple steps to fix a problem (F2)");
        _toolTip.SetToolTip(_import, "Add a certificate file (.pfx) to the computer store (Ctrl+I)");
        _toolTip.SetToolTip(_verify, "Open each secure website and check that visitors see a valid certificate");
        _toolTip.SetToolTip(_healthFindings, "See all problems MICRO found (F8)");
        _toolTip.SetToolTip(_settingsBtn, "Change folders, renewal warning days, and other options");
        _toolTip.SetToolTip(_viewModeBtn, "Switch between Grandma-friendly Simple View and full IT Pro View");

        BuildBindingsTab();
        BuildCertificatesTab();
        BuildMappingsTab();
        BuildCcsTab();
        BuildRenewalsTab();
        BuildBackupsTab();
        BuildFarmTab();
        BuildCoverageTab();
        _homeTab.ToolTipText = "Start here. A plain summary of your websites and what to do next.";
        _bindTab.ToolTipText = "Your websites and the secure (HTTPS) addresses visitors use.";
        _certTab.ToolTipText = "Certificates installed on this computer.";
        _mapTab.ToolTipText = "Advanced: the certificates Windows really sends to visitors.";
        _ccsTab.ToolTipText = "Advanced: a shared folder of certificate files Windows loads by website name.";
        _renewalTab.ToolTipText = "Certificates that are old or will expire soon.";
        _backupTab.ToolTipText = "Saved changes you can put back.";
        _farmTab.ToolTipText = "Advanced: compare certificates with other servers.";
        _coverageTab.ToolTipText = "Advanced: websites that still open on an unsafe address (plain HTTP).";
        _homeTab.Controls.Add(BuildHomeTab());
        _tabs.TabPages.AddRange([_homeTab, _bindTab, _certTab, _mapTab, _ccsTab, _renewalTab, _backupTab, _farmTab, _coverageTab]);

        // Hide the default cramped top tab strip; navigation is driven by the left sidebar.
        _tabs.Appearance = TabAppearance.FlatButtons;
        _tabs.ItemSize = new Size(0, 1);
        _tabs.SizeMode = TabSizeMode.Fixed;
        _tabs.Padding = Point.Empty;
        _tabs.SelectedIndexChanged += (_, _) => UpdateSidebarSelection();
        _tabs.HandleCreated += (_, _) => UpdateSidebarSelection();

        RegisterTabFilters();
        var sidebar = BuildSidebar();

        // Status bar + optional UAC relaunch
        _relaunchAdmin.Text = "Restart as admin";
        _relaunchAdmin.Visible = !IsAdministrator();
        _relaunchAdmin.Click += (_, _) => RelaunchAsAdministrator();
        _status.Dock = DockStyle.Fill;
        _status.AutoEllipsis = true;
        _status.Margin = new Padding(0, 3, 8, 3);
        _dashboardProgress.Anchor = AnchorStyles.Right;
        _dashboardProgress.Margin = new Padding(6, 5, 6, 5);
        GridHelper.StyleButton(_relaunchAdmin);
        var statusBar = new TableLayoutPanel
        {
            Dock = DockStyle.Bottom,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 3,
            RowCount = 1,
            Padding = new Padding(8, 4, 8, 4),
            BackColor = GridHelper.BarBack
        };
        statusBar.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        statusBar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        statusBar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        statusBar.Controls.Add(_status, 0, 0);
        statusBar.Controls.Add(_dashboardProgress, 1, 0);
        statusBar.Controls.Add(_relaunchAdmin, 2, 0);

        var topDivider = new Panel
        {
            Dock = DockStyle.Top,
            Height = 1,
            BackColor = Color.FromArgb(226, 232, 240)
        };
        var statusDivider = new Panel
        {
            Dock = DockStyle.Bottom,
            Height = 1,
            BackColor = Color.FromArgb(226, 232, 240)
        };

        _menuStrip = BuildMainMenu();
        MainMenuStrip = _menuStrip;

        Controls.Add(_tabs);
        Controls.Add(sidebar);
        Controls.Add(topDivider);
        Controls.Add(top);
        if (!IsAdministrator())
        {
            var adminNoticeBar = BuildReadOnlyAdminNoticeBar();
            Controls.Add(adminNoticeBar);
        }
        Controls.Add(_menuStrip);
        Controls.Add(statusDivider);
        Controls.Add(statusBar);

        ApplyViewMode();
        UpdateSidebarSelection();
        AttachContextMenus();
        UpdateActionButtons();
        GridHelper.ApplyAccessibilityIfEnabled(this);
        _handoffDebounce.Tick += (_, _) => OnHandoffWatcherTick();
        ConfigureHandoffWatcher();
        _trayTimer.Tick += (_, _) => OnTrayMonitorTick();
        ConfigureTrayMonitor();
        if (wakeupEvent is not null)
        {
            _wakeupRegistration = ThreadPool.RegisterWaitForSingleObject(
                wakeupEvent,
                (_, _) =>
                {
                    if (IsDisposed || !IsHandleCreated) return;
                    BeginInvoke(() =>
                    {
                        if (IsDisposed) return;
                        Show();
                        WindowState = FormWindowState.Normal;
                        Activate();
                    });
                },
                null,
                Timeout.Infinite,
                executeOnlyOnce: false);
        }

        FormClosed += (_, _) =>
        {
            _wakeupRegistration?.Unregister(null);
            _handoffDebounce.Stop();
            _handoffDebounce.Dispose();
            _handoffWatcher?.Dispose();
            _trayTimer.Stop();
            _trayTimer.Dispose();
            if (_trayIcon is not null)
            {
                _trayIcon.Visible = false;
                _trayIcon.Dispose();
                _trayIcon = null;
            }
        };

        _status.Text = IsAdministrator()
            ? "Ready. You can make changes. MICRO saves a backup before every change."
            : "Ready to look only. Click 'Restart as admin' to make changes.";
    }

    private Panel BuildReadOnlyAdminNoticeBar()
    {
        var back = Color.FromArgb(255, 251, 235);
        var grid = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 2,
            RowCount = 1,
            BackColor = back,
            Padding = new Padding(12, 6, 12, 6),
            Margin = Padding.Empty
        };
        grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        grid.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

        var msg = new Label
        {
            Text = "Read-Only Mode (Not Administrator) — Inspect websites, CVE patches, and export a PDF Fix Plan; unlock Admin Mode to apply changes.",
            AutoSize = true,
            Anchor = AnchorStyles.Left,
            ForeColor = Color.FromArgb(146, 64, 14),
            Font = new Font("Segoe UI", 9f, FontStyle.Bold),
            Margin = new Padding(0, 4, 12, 4)
        };

        var unlockBtn = new Button { Text = "Unlock Admin Mode" };
        GridHelper.StylePrimaryButton(unlockBtn, minWidth: 158);
        unlockBtn.Margin = new Padding(0);
        unlockBtn.Click += (_, _) => RelaunchAsAdministrator();

        var pdfBtn = new Button { Text = "Save PDF Fix Plan…" };
        GridHelper.StyleButton(pdfBtn, minWidth: 156);
        pdfBtn.Margin = new Padding(0, 0, 8, 0);
        pdfBtn.Click += (_, _) => ExportPdfReport();

        var actions = new FlowLayoutPanel
        {
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            FlowDirection = FlowDirection.LeftToRight,
            WrapContents = false,
            Anchor = AnchorStyles.Right,
            BackColor = back,
            Margin = Padding.Empty,
            Padding = Padding.Empty
        };
        actions.Controls.Add(pdfBtn);
        actions.Controls.Add(unlockBtn);

        grid.Controls.Add(msg, 0, 0);
        grid.Controls.Add(actions, 1, 0);

        var wrapper = new Panel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            BackColor = back
        };
        var divider = new Panel { Dock = DockStyle.Bottom, Height = 1, BackColor = Color.FromArgb(253, 230, 138) };
        wrapper.Controls.Add(grid);
        wrapper.Controls.Add(divider);
        return wrapper;
    }

    private static Button ConfigureTopButton(Button btn, string text, EventHandler onClick)
    {
        btn.Text = text;
        btn.Click += onClick;
        return btn;
    }

    private MenuStrip BuildMainMenu()
    {
        var menu = new MenuStrip
        {
            Dock = DockStyle.Top,
            BackColor = SystemColors.Window,
            Padding = new Padding(6, 2, 0, 2)
        };

        // File menu
        var fileMenu = new ToolStripMenuItem("&File");
        fileMenu.DropDownItems.Add(MakeMenuItem("&Refresh IIS", Keys.F5, (_, _) => RefreshData()));
        fileMenu.DropDownItems.Add(new ToolStripSeparator());
        fileMenu.DropDownItems.Add(MakeMenuItem("&Import PFX…", Keys.Control | Keys.I, (_, _) => ImportPfx()));
        fileMenu.DropDownItems.Add(MakeMenuItem("Export &PDF Audit Report…", Keys.None, (_, _) => ExportPdfReport()));
        fileMenu.DropDownItems.Add(MakeMenuItem("&Export Compliance Report…", Keys.Control | Keys.E, (_, _) => ExportReport()));
        fileMenu.DropDownItems.Add(MakeMenuItem("Export &Diagnostics Bundle (.zip)…", Keys.Control | Keys.Shift | Keys.E, (_, _) => ExportDiagnosticsBundle()));
        fileMenu.DropDownItems.Add(MakeMenuItem("Export &Anonymized Support Bundle (.zip)…", Keys.None, (_, _) => ExportDiagnosticsBundle(anonymizeForSupport: true)));
        fileMenu.DropDownItems.Add(MakeMenuItem("&Restore Website Snapshot (.zip)…", Keys.None, (_, _) => OpenRestoreSnapshotDialog()));
        fileMenu.DropDownItems.Add(MakeMenuItem("View Change Journal…", Keys.None, (_, _) => ShowChangeJournal()));
        fileMenu.DropDownItems.Add(MakeMenuItem("Export Change &Journal…", Keys.None, (_, _) => ExportChangeJournal()));
        fileMenu.DropDownItems.Add(new ToolStripSeparator());
        fileMenu.DropDownItems.Add(MakeMenuItem("&Settings…", Keys.None, (_, _) => OpenSettings()));
        var relaunchItem = MakeMenuItem("Relaunch as &Administrator", Keys.None, (_, _) => RelaunchAsAdministrator());
        relaunchItem.Visible = !IsAdministrator();
        fileMenu.DropDownItems.Add(relaunchItem);
        fileMenu.DropDownItems.Add(new ToolStripSeparator());
        fileMenu.DropDownItems.Add(MakeMenuItem("E&xit", Keys.Alt | Keys.F4, (_, _) => { _allowRealExit = true; Close(); }));

        // View menu
        var viewMenu = new ToolStripMenuItem("&View");
        viewMenu.DropDownItems.Add(MakeMenuItem("&Home", Keys.Control | Keys.D0, (_, _) => _tabs.SelectedTab = _homeTab));
        viewMenu.DropDownItems.Add(MakeMenuItem("&1. My websites", Keys.Control | Keys.D1, (_, _) => _tabs.SelectedTab = _bindTab));
        viewMenu.DropDownItems.Add(MakeMenuItem("&2. My certificates", Keys.Control | Keys.D2, (_, _) => _tabs.SelectedTab = _certTab));
        viewMenu.DropDownItems.Add(MakeMenuItem("&3. What visitors see (advanced)", Keys.Control | Keys.D3, (_, _) => _tabs.SelectedTab = _mapTab));
        viewMenu.DropDownItems.Add(MakeMenuItem("&4. Shared folder (advanced)", Keys.Control | Keys.D4, (_, _) => _tabs.SelectedTab = _ccsTab));
        viewMenu.DropDownItems.Add(MakeMenuItem("&5. Renew certificates", Keys.Control | Keys.D5, (_, _) => _tabs.SelectedTab = _renewalTab));
        viewMenu.DropDownItems.Add(MakeMenuItem("&6. Undo a change", Keys.Control | Keys.D6, (_, _) => _tabs.SelectedTab = _backupTab));
        viewMenu.DropDownItems.Add(MakeMenuItem("&7. Other servers (advanced)", Keys.Control | Keys.D7, (_, _) => _tabs.SelectedTab = _farmTab));
        viewMenu.DropDownItems.Add(MakeMenuItem("&8. Unsafe web addresses (advanced)", Keys.Control | Keys.D8, (_, _) => _tabs.SelectedTab = _coverageTab));
        viewMenu.DropDownItems.Add(new ToolStripSeparator());
        viewMenu.DropDownItems.Add(MakeMenuItem("&Quick Launch Commands…", Keys.Control | Keys.K, (_, _) => OpenCommandPalette()));
        viewMenu.DropDownItems.Add(new ToolStripSeparator());
        viewMenu.DropDownItems.Add(MakeMenuItem("Topology &Health Findings…", Keys.F8, (_, _) => ShowHealthFindings()));
        viewMenu.DropDownItems.Add(MakeMenuItem("Verify TLS (&SNI) — All Bindings", Keys.None, (_, _) => VerifyTlsAll()));
        viewMenu.DropDownItems.Add(MakeMenuItem("Verify &Selected Binding", Keys.None, (_, _) => VerifySelectedBinding()));
        viewMenu.DropDownItems.Add(MakeMenuItem("&Audit TLS Protocols & Ciphers (Selected)…", Keys.None, (_, _) => AuditSelectedBindingTls()));
        viewMenu.DropDownItems.Add(MakeMenuItem("&Recommended Server Security Pack…", Keys.None, (_, _) => OpenServerSafetyPreset()));
        viewMenu.DropDownItems.Add(MakeMenuItem("Check &External Reachability (DNS / Firewall)…", Keys.None, (_, _) => OpenExternalReachabilityCheck()));
        viewMenu.DropDownItems.Add(MakeMenuItem("&Harden TLS (SCHANNEL)…", Keys.None, (_, _) => OpenTlsHardening()));
        viewMenu.DropDownItems.Add(MakeMenuItem("&CIS IIS 10 Checklist…", Keys.None, (_, _) => OpenCisChecklist()));
        viewMenu.DropDownItems.Add(MakeMenuItem("Check IIS Security &Patches…", Keys.None, (_, _) => OpenIisPatchCheck()));
        viewMenu.DropDownItems.Add(MakeMenuItem("Automatic &Daily Audits…", Keys.None, (_, _) => OpenScheduledAuditDialog()));
        viewMenu.DropDownItems.Add(MakeMenuItem("Toggle &Demo / Practice Mode", Keys.None, (_, _) => ToggleDemoMode()));
        viewMenu.DropDownItems.Add(MakeMenuItem("Toggle &Large Text / High-Contrast Mode", Keys.None, (_, _) => ToggleAccessibilityMode()));
        viewMenu.DropDownItems.Add(MakeMenuItem("Certificate &Expiry Roadmap (30/60/90d)…", Keys.None, (_, _) => OpenExpiryRoadmap()));
        viewMenu.DropDownItems.Add(MakeMenuItem("Saved &Baseline && Drift…", Keys.None, (_, _) => OpenBaselineDrift()));
        viewMenu.DropDownItems.Add(MakeMenuItem("Generate &CSR / Complete Certificate…", Keys.None, (_, _) => OpenCsrDialog()));
        viewMenu.DropDownItems.Add(MakeMenuItem("Get Free Let's Encrypt / &ACME Certificate…", Keys.None, (_, _) => OpenAcmeDialog()));
        viewMenu.DropDownItems.Add(MakeMenuItem("Create Self-Si&gned Certificate…", Keys.None, (_, _) => OpenCreateSelfSignedDialog()));

        // Help menu + About
        var helpMenu = new ToolStripMenuItem("&Help");
        helpMenu.DropDownItems.Add(MakeMenuItem("&Fix a Problem (step by step)…", Keys.F2, (_, _) => OpenGuidedAssistant()));
        helpMenu.DropDownItems.Add(MakeMenuItem("Run System Readiness Check…", Keys.None, (_, _) => RunReadinessCheck()));
        helpMenu.DropDownItems.Add(MakeMenuItem("View App &Error Logs…", Keys.None, (_, _) => ShowAppErrorLogs()));
        helpMenu.DropDownItems.Add(new ToolStripSeparator());
        helpMenu.DropDownItems.Add(MakeMenuItem("&View Help", Keys.F1, (_, _) => ShowHelp(HelpTopicKey.Overview)));
        helpMenu.DropDownItems.Add(MakeMenuItem("&Overview && Quick Start", Keys.None, (_, _) => ShowHelp(HelpTopicKey.Overview)));
        helpMenu.DropDownItems.Add(MakeMenuItem("&Privilege Levels && UAC Elevation", Keys.None, (_, _) => ShowHelp(HelpTopicKey.Elevation)));

        var workflowsSub = new ToolStripMenuItem("Tabs && &Workflows");
        workflowsSub.DropDownItems.Add(MakeMenuItem("HTTPS Bindings Tab", Keys.None, (_, _) => ShowHelp(HelpTopicKey.Bindings)));
        workflowsSub.DropDownItems.Add(MakeMenuItem("LocalMachine Certificates Tab", Keys.None, (_, _) => ShowHelp(HelpTopicKey.Certificates)));
        workflowsSub.DropDownItems.Add(MakeMenuItem("HTTP.sys SSL Mappings Tab", Keys.None, (_, _) => ShowHelp(HelpTopicKey.HttpSys)));
        workflowsSub.DropDownItems.Add(MakeMenuItem("Central Certificate Store (CCS) Tab", Keys.None, (_, _) => ShowHelp(HelpTopicKey.Ccs)));
        workflowsSub.DropDownItems.Add(MakeMenuItem("Renewal Posture && Handoff Tab", Keys.None, (_, _) => ShowHelp(HelpTopicKey.Renewal)));
        workflowsSub.DropDownItems.Add(MakeMenuItem("Backups && Rollback Tab", Keys.None, (_, _) => ShowHelp(HelpTopicKey.Backups)));
        workflowsSub.DropDownItems.Add(MakeMenuItem("HTTP Coverage Tab", Keys.None, (_, _) => ShowHelp(HelpTopicKey.HttpCoverage)));
        workflowsSub.DropDownItems.Add(MakeMenuItem("Web Farm && CLI Automation", Keys.None, (_, _) => ShowHelp(HelpTopicKey.FarmAndCli)));
        workflowsSub.DropDownItems.Add(new ToolStripSeparator());
        workflowsSub.DropDownItems.Add(MakeMenuItem("Live TLS (SNI), Findings && Reports", Keys.None, (_, _) => ShowHelp(HelpTopicKey.TlsAndFindings)));
        workflowsSub.DropDownItems.Add(MakeMenuItem("Settings, Security && Passwords", Keys.None, (_, _) => ShowHelp(HelpTopicKey.SecurityAndSettings)));
        workflowsSub.DropDownItems.Add(MakeMenuItem("Change Journal && Audit Trail", Keys.None, (_, _) => ShowHelp(HelpTopicKey.Journal)));
        workflowsSub.DropDownItems.Add(MakeMenuItem("TLS Hardening (SCHANNEL)", Keys.None, (_, _) => ShowHelp(HelpTopicKey.TlsHardening)));
        workflowsSub.DropDownItems.Add(MakeMenuItem("CIS IIS 10 Hardening Checklist", Keys.None, (_, _) => ShowHelp(HelpTopicKey.CisChecklist)));
        workflowsSub.DropDownItems.Add(MakeMenuItem("Baseline && Drift", Keys.None, (_, _) => ShowHelp(HelpTopicKey.Baseline)));
        helpMenu.DropDownItems.Add(workflowsSub);

        helpMenu.DropDownItems.Add(MakeMenuItem("&Troubleshooting && Known Limitations", Keys.None, (_, _) => ShowHelp(HelpTopicKey.Troubleshooting)));
        helpMenu.DropDownItems.Add(MakeMenuItem("&Keyboard Shortcuts && UI Tips", Keys.None, (_, _) => ShowHelp(HelpTopicKey.Shortcuts)));
        helpMenu.DropDownItems.Add(new ToolStripSeparator());
        helpMenu.DropDownItems.Add(MakeMenuItem("&About MicroIIS-Care…", Keys.None, (_, _) => ShowAbout()));

        menu.Items.AddRange([fileMenu, viewMenu, helpMenu]);
        return menu;
    }

    private static ToolStripMenuItem MakeMenuItem(string text, Keys shortcut, EventHandler onClick)
    {
        var item = new ToolStripMenuItem(text, null, onClick);
        if (shortcut != Keys.None)
            item.ShortcutKeys = shortcut;
        return item;
    }

    private void OpenEasyCertificateWizard(BindingRecord? preselected = null)
    {
        if (!CanChangeBinding()) return;

        using var dlg = new EasyCertificateWizardDialog(
            _iis,
            _tlsProbe,
            _backup,
            _bindingRows,
            IsAdministrator(),
            preselected,
            _plainHttpRows);

        if (dlg.ShowDialog(this) == DialogResult.OK && dlg.AnyChangeApplied)
            RefreshData();
    }

    private void ToggleViewMode()
    {
        _easyMode = !_easyMode;
        var updated = (_settings with { EasyMode = _easyMode }).Normalized();
        var save = _settingsService.Save(updated);
        if (save.Ok)
            _settings = updated;
        ApplyViewMode();
        UpdateActionButtons();
    }

    private void ApplyViewMode()
    {
        _menuStrip.Visible = !_easyMode;
        _import.Visible = !_easyMode;
        _settingsBtn.Visible = !_easyMode;
        _cisChecklistBtn.Visible = !_easyMode;
        _easyWizardBtn.Visible = _easyMode;
        _viewModeBtn.Text = _easyMode ? "IT Pro View" : "Simple View";

        if (_sidebarCertItem is not null)
            _sidebarCertItem.Visible = !_easyMode;

        if (_sidebarAdvancedToggle is not null)
        {
            _sidebarAdvancedToggle.Visible = !_easyMode;
            if (_sidebarAdvancedToggle is Button advBtn)
                advBtn.Text = "  Show advanced tools \u25BE";
        }

        foreach (var item in _sidebarAdvancedItems)
            item.Visible = false;

        if (_easyMode && _tabs.SelectedTab is { } sel &&
            (sel == _certTab || sel == _mapTab || sel == _coverageTab || sel == _ccsTab || sel == _farmTab))
        {
            _tabs.SelectedTab = _homeTab;
        }

        _bindTechnical.Visible = !_easyMode;
        _renewalTechnical.Visible = !_easyMode;
        if (_easyMode)
        {
            _bindTechnical.Checked = false;
            _renewalTechnical.Checked = false;
        }

        UpdateBackupsLayoutVisibility();
        UpdateRenewalsLayoutVisibility();
    }

    private void OpenGuidedAssistant()
    {
        using var dlg = new GuidedSslAssistantDialog(_bindingRows, _iisDiscoveryAvailable);
        if (dlg.ShowDialog(this) != DialogResult.OK)
            return;

        if (dlg.ChosenBinding is { } b)
        {
            _tabs.SelectedTab = _bindTab;
            SelectRow(_bindings, (BindingRecord row) =>
                string.Equals(row.SiteName, b.SiteName, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(row.BindingInformation, b.BindingInformation, StringComparison.OrdinalIgnoreCase));
        }

        switch (dlg.ChosenAction)
        {
            case AssistantAction.AssignCertificate:
                AssignSelected();
                break;
            case AssistantAction.VerifyLiveTls:
                VerifySelectedBinding();
                break;
            case AssistantAction.AddHttpsBinding:
                _tabs.SelectedTab = _bindTab;
                AddBinding();
                break;
            case AssistantAction.OpenHttpCoverage:
                _tabs.SelectedTab = _coverageTab;
                break;
            case AssistantAction.InspectCertificate:
                InspectSelectedBindingCert();
                break;
            case AssistantAction.OpenRenewals:
                _tabs.SelectedTab = _renewalTab;
                break;
            case AssistantAction.FixAllBrokenOrExpiring:
                RunGuidedFixAll();
                break;
            case AssistantAction.OpenAcme:
                OpenAcmeDialog(dlg.ChosenBinding);
                break;
            case AssistantAction.CheckReachability:
                OpenExternalReachabilityCheck();
                break;
            case AssistantAction.OpenSecurityPack:
                OpenServerSafetyPreset();
                break;
            case AssistantAction.RunAutoPilotFix:
                OpenBatchFixWizard();
                break;
            case AssistantAction.OpenIisPatches:
                OpenIisPatchCheck();
                break;
            case AssistantAction.SavePdfReport:
                ExportPdfReport();
                break;
            case AssistantAction.OpenExpiryRoadmap:
                OpenExpiryRoadmap();
                break;
        }
    }

    private void RunGuidedFixAll()
    {
        if (!CanChangeBinding()) return;

        var targets = _bindingRows
            .Where(b => (b.SslFlags & 2) == 0 && (IisService.IsBindingCritical(b) || IisService.IsBindingWarning(b)))
            .ToList();

        if (targets.Count == 0)
        {
            if (_bindingRows.Any(b => (b.SslFlags & 2) != 0 && (IisService.IsBindingCritical(b) || IisService.IsBindingWarning(b))))
                _tabs.SelectedTab = _ccsTab;
            else
                Notify("All non-CCS websites look healthy! Opening Problems list if any warnings remain.", "No broken websites");
            return;
        }

        if (!Confirm("Fix all broken or expiring websites",
                $"MICRO found {targets.Count} website(s) that need a certificate update:\n\n" +
                string.Join("\n", targets.Select(t => $"  • {t.SiteName} ({t.DisplayHost}) — {PlainCertificateStatus(t.CertificateStatus)}")) +
                "\n\nWe will guide you through attaching a valid certificate step by step (and save a backup before every change). Start now?"))
        {
            return;
        }

        var anyApplied = false;
        foreach (var target in targets)
        {
            using var wizard = new EasyCertificateWizardDialog(
                _iis,
                _tlsProbe,
                _backup,
                _bindingRows,
                IsAdministrator(),
                target);

            if (wizard.ShowDialog(this) == DialogResult.OK && wizard.AnyChangeApplied)
                anyApplied = true;
            else
                break;
        }

        if (anyApplied)
            RefreshData();
    }

    private void ShowHelp(HelpTopicKey initialTopic = HelpTopicKey.Overview)
    {
        using var dlg = new HelpDialog(_settings, initialTopic);
        dlg.ShowDialog(this);
    }

    private void ShowAbout()
    {
        using var dlg = new AboutDialog(_settings, IsAdministrator(), () => ShowHelp(HelpTopicKey.Overview));
        dlg.ShowDialog(this);
    }

    protected override void OnShown(EventArgs e)
    {
        base.OnShown(e);
        RefreshData();
        _ = RefreshIisPatchFeedAsync();

        if (_settings.ShowWelcomeOnStartup && _resumeState is null)
            ShowStartupWelcome();
    }

    private void ShowStartupWelcome()
    {
        using var dlg = new WelcomeDialog();
        dlg.ShowDialog(this);

        if (dlg.DontShowAgain)
        {
            var updated = (_settings with { ShowWelcomeOnStartup = false }).Normalized();
            if (_settingsService.Save(updated).Ok)
                _settings = updated;
        }

        switch (dlg.SelectedAction)
        {
            case WelcomeAction.Patches:
                OpenIisPatchCheck();
                break;
            case WelcomeAction.CertificateWizard:
                OpenEasyCertificateWizard();
                break;
            case WelcomeAction.DemoMode:
                if (!_demoMode) ToggleDemoMode();
                break;
        }
    }

    private void AttachContextMenus()
    {
        var bindMenu = new ContextMenuStrip();
        bindMenu.Items.Add("Verify TLS (selected binding)", null, (_, _) => VerifySelectedBinding());
        bindMenu.Items.Add("Audit TLS Protocols & Ciphers…", null, (_, _) => AuditSelectedBindingTls());
        bindMenu.Items.Add("Assign Certificate…", null, (_, _) => AssignSelected());
        bindMenu.Items.Add("Add Binding…", null, (_, _) => AddBinding());
        bindMenu.Items.Add("Remove Binding…", null, (_, _) => RemoveSelectedBinding());
        bindMenu.Items.Add("Generate CSR for Host…", null, (_, _) => OpenCsrDialog(SelectedBinding()?.HostName ?? ""));
        bindMenu.Items.Add("Certificate Details…", null, (_, _) => InspectSelectedBindingCert());
        bindMenu.Items.Add("Convert SSL Mode (SNI / CCS)…", null, (_, _) => ConvertSelectedSslMode());
        bindMenu.Items.Add("Restart IIS Site…", null, (_, _) => RestartSelectedSite());
        bindMenu.Items.Add("Move website content…", null, async (_, _) => await MoveSelectedWebsiteContentAsync());
        bindMenu.Items.Add(new ToolStripSeparator());
        bindMenu.Items.Add("Jump to HTTP.sys Mapping", null, (_, _) => JumpFromBindingToMapping());
        bindMenu.Items.Add("Jump to CCS Resolution", null, (_, _) => JumpFromBindingToCcs());
        bindMenu.Items.Add("Jump to Renewal Posture", null, (_, _) => JumpFromBindingToRenewal());
        bindMenu.Items.Add(new ToolStripSeparator());
        bindMenu.Items.Add("Copy Thumbprint", null, (_, _) => CopyText(SelectedBinding()?.CertificateThumbprint));
        bindMenu.Items.Add("Copy Host Name", null, (_, _) => CopyText(SelectedBinding()?.HostName));
        _bindings.ContextMenuStrip = bindMenu;
        _bindings.CellDoubleClick += (_, e) => { if (e.RowIndex >= 0) InspectSelectedBindingCert(); };

        var certMenu = new ContextMenuStrip();
        certMenu.Items.Add("Certificate Details…", null, (_, _) => InspectSelectedMachineCert());
        certMenu.Items.Add("Remove Unused Certificate…", null, (_, _) => RemoveSelectedUnusedCert());
        certMenu.Items.Add("Copy Thumbprint", null, (_, _) => CopyText((_certificates.CurrentRow?.DataBoundItem as CertificateHygieneRow)?.Thumbprint));
        _certificates.ContextMenuStrip = certMenu;
        _certificates.CellDoubleClick += (_, e) => { if (e.RowIndex >= 0) InspectSelectedMachineCert(); };

        var mapMenu = new ContextMenuStrip();
        mapMenu.Items.Add("Sync HTTP.sys to IIS Binding…", null, (_, _) => SyncSelectedHttpSysMapping());
        mapMenu.Items.Add("Remove Orphan Mapping…", null, (_, _) => DeleteSelectedOrphanMapping());
        mapMenu.Items.Add("Jump to IIS Binding", null, (_, _) => JumpFromMappingToBinding());
        mapMenu.Items.Add("Copy Endpoint Key", null, (_, _) => CopyText((_mappings.CurrentRow?.DataBoundItem as SslMappingRow)?.Endpoint));
        _mappings.ContextMenuStrip = mapMenu;

        var ccsFileMenu = new ContextMenuStrip();
        ccsFileMenu.Items.Add("Certificate Details…", null, (_, _) => InspectSelectedCcsFile());
        ccsFileMenu.Items.Add("Fix Selected Name…", null, (_, _) => RenameCcsStoreFile());
        ccsFileMenu.Items.Add("Remove Orphan File…", null, (_, _) => RemoveCcsOrphanFile());
        ccsFileMenu.Items.Add("Copy Thumbprint", null, (_, _) => CopyText(SelectedStoreFileQuiet()?.Thumbprint));
        _ccsFiles.ContextMenuStrip = ccsFileMenu;
        _ccsFiles.CellDoubleClick += (_, e) => { if (e.RowIndex >= 0) InspectSelectedCcsFile(); };

        var renewalMenu = new ContextMenuStrip();
        renewalMenu.Items.Add("Plan Renewal (Dry Run)…", null, (_, _) => PlanRenewal());
        renewalMenu.Items.Add("Renew from Handoff…", null, (_, _) => RenewFromHandoff());
        renewalMenu.Items.Add("Jump to IIS Binding", null, (_, _) => JumpFromRenewalToBinding());
        _renewal.ContextMenuStrip = renewalMenu;
    }

    private static void CopyText(string? value)
    {
        if (!string.IsNullOrWhiteSpace(value))
            Clipboard.SetText(value);
    }

    private void UpdateActionButtons()
    {
        var canMutate = !_ccsBusy && !_rollingBack && !_siteMigrationBusy;
        var hasStoreFiles = _ccsFileRows.Count > 0;
        _dashboardProgress.Visible = _refreshing || _probing || _farmBusy || _ccsBusy || _rollingBack || _siteMigrationBusy || _readinessBusy;
        UpdateDashboard();

        _refresh.Enabled = !_refreshing && !_ccsBusy && !_siteMigrationBusy;
        _easyWizardBtn.Enabled = canMutate;
        _import.Enabled = canMutate;
        _assignFromTab.Enabled = canMutate;
        _verify.Enabled = !_probing;
        _convertSslMode.Enabled = canMutate;
        _addBinding.Enabled = canMutate;
        _removeBinding.Enabled = canMutate;
        _restartSite.Enabled = canMutate;
        _checkAllRevocation.Enabled = !_probing;
        _removeUnusedCert.Enabled = canMutate;
        _cleanAllExpiredCerts.Enabled = canMutate;
        _assignMatchingSites.Enabled = canMutate;
        _syncHttpSys.Enabled = canMutate;
        _deleteOrphanMapping.Enabled = canMutate;
        _ccsConfigure.Enabled = canMutate;
        _ccsRefreshCcs.Enabled = !_ccsBusy && !_refreshing && !_siteMigrationBusy;
        _ccsImportFile.Enabled = canMutate;
        _ccsDisable.Enabled = canMutate && _ccsLatest.Enabled;
        _fixCcsFileName.Enabled = canMutate && hasStoreFiles;
        _removeCcsFile.Enabled = canMutate && hasStoreFiles;
        _renewNow.Enabled = canMutate;
        _renewBatch.Enabled = canMutate && _renewalRows.Any(r => r.HandoffReady);
        _restore.Enabled = canMutate;
        _pruneBackups.Enabled = canMutate;
        _restoreCcsSnapshot.Enabled = canMutate;
        _restoreCcsFile.Enabled = canMutate;
        _runAcme.Enabled = !_ccsBusy && !_rollingBack;
        _openCsrCerts.Enabled = canMutate;
        _auditProtocols.Enabled = !_probing;
        _createSelfSignedCert.Enabled = !_rollingBack && !_siteMigrationBusy;
        _auditFarm.Enabled = !_farmBusy;
        _probeFarmNodes.Enabled = !_farmBusy && _farmRows.Count > 0;
        _fixFarmDrift.Enabled = !_farmBusy && _farmRows.Any(r => r.Consistency.StartsWith("DRIFT", StringComparison.OrdinalIgnoreCase));
        _sidebarAdminBtn.Visible = !IsAdministrator();
        UpdateFindingsButtonStyle();
        UpdateSidebarBadges();
    }

    protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
    {
        if (keyData == (Keys.Control | Keys.K))
        {
            OpenCommandPalette();
            return true;
        }

        if (keyData == (Keys.Control | Keys.F) &&
            _tabs.SelectedTab is { } active &&
            _tabFilters.TryGetValue(active, out var filterBox))
        {
            filterBox.Focus();
            filterBox.SelectAll();
            return true;
        }

        return base.ProcessCmdKey(ref msg, keyData);
    }

    private void RegisterTabFilters()
    {
        _tabFilters[_bindTab] = _bindFilter;
        _tabFilters[_certTab] = _certFilter;
        _tabFilters[_mapTab] = _mapFilter;
        _tabFilters[_ccsTab] = _ccsFileFilter;
        _tabFilters[_renewalTab] = _renewalFilter;
        _tabFilters[_farmTab] = _farmFilter;
        _tabFilters[_coverageTab] = _coverageFilter;
    }

    private Control BuildSidebar()
    {
        var sidebar = new Panel
        {
            Dock = DockStyle.Left,
            Width = 260,
            BackColor = GridHelper.SidebarBack
        };

        var rightBorder = new Panel
        {
            Dock = DockStyle.Right,
            Width = 1,
            BackColor = Color.FromArgb(226, 232, 240)
        };

        // Brand header at top
        var brand = new Panel
        {
            Dock = DockStyle.Top,
            Height = 64,
            Padding = new Padding(14, 12, 12, 8),
            BackColor = GridHelper.SidebarBack
        };
        var brandTitle = new Label
        {
            Text = "MICRO-ISS-Manager",
            Dock = DockStyle.Top,
            AutoSize = true,
            Font = new Font("Segoe UI", 11.5f, FontStyle.Bold),
            ForeColor = Color.FromArgb(15, 23, 42)
        };
        var brandSub = new Label
        {
            Text = "Website certificate helper",
            Dock = DockStyle.Top,
            AutoSize = true,
            MaximumSize = new Size(210, 0),
            AutoEllipsis = true,
            Font = new Font("Segoe UI", 8.5f),
            ForeColor = Color.FromArgb(100, 116, 139)
        };
        brand.Controls.Add(brandSub);
        brand.Controls.Add(brandTitle);

        // Footer card (Admin mode + Setup + Help)
        var footer = new TableLayoutPanel
        {
            Dock = DockStyle.Bottom,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1,
            RowCount = 2,
            Padding = new Padding(10, 8, 10, 10),
            BackColor = GridHelper.SidebarBack
        };
        footer.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        footer.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        footer.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var isAdmin = IsAdministrator();
        var modeCard = new Panel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Margin = new Padding(0, 0, 0, 8),
            Padding = new Padding(10, 8, 10, 8),
            BackColor = isAdmin ? Color.FromArgb(236, 253, 245) : Color.FromArgb(255, 251, 235),
            BorderStyle = BorderStyle.FixedSingle
        };
        var modeLabel = new Label
        {
            Text = isAdmin ? "Can make changes" : "Look only",
            Dock = DockStyle.Top,
            AutoSize = true,
            Font = new Font("Segoe UI", 9f, FontStyle.Bold),
            ForeColor = isAdmin ? Color.FromArgb(22, 101, 52) : Color.FromArgb(146, 64, 14)
        };
        var modeDesc = new Label
        {
            Text = isAdmin
                ? "A backup is saved before every change."
                : "Restart as admin to make changes.",
            Dock = DockStyle.Top,
            AutoSize = true,
            MaximumSize = new Size(204, 0),
            Font = new Font("Segoe UI", 8f),
            ForeColor = Color.FromArgb(71, 85, 105),
            Padding = new Padding(0, 2, 0, isAdmin ? 0 : 6)
        };
        _sidebarAdminBtn.Text = "Restart as admin";
        _sidebarAdminBtn.Dock = DockStyle.Top;
        _sidebarAdminBtn.Visible = !isAdmin;
        GridHelper.StyleButton(_sidebarAdminBtn, minWidth: 120);
        _sidebarAdminBtn.Click += (_, _) => RelaunchAsAdministrator();
        modeCard.Controls.Add(_sidebarAdminBtn);
        modeCard.Controls.Add(modeDesc);
        modeCard.Controls.Add(modeLabel);

        var footerLinks = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 2,
            RowCount = 1,
            Margin = Padding.Empty,
            Padding = Padding.Empty
        };
        footerLinks.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
        footerLinks.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
        footerLinks.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        var setupBtn = new Button { Text = "Run a check", Name = "SidebarSetupButton" };
        GridHelper.StyleButton(setupBtn, minWidth: 0);
        setupBtn.AutoSize = false;
        setupBtn.Height = 32;
        setupBtn.Dock = DockStyle.Fill;
        setupBtn.Padding = new Padding(4, 2, 4, 2);
        setupBtn.Margin = new Padding(0, 0, 4, 0);
        setupBtn.Click += (_, _) => RunReadinessCheck();

        var helpBtn = new Button { Text = "Help (F1)", Name = "SidebarHelpButton" };
        GridHelper.StyleButton(helpBtn, minWidth: 0);
        helpBtn.AutoSize = false;
        helpBtn.Height = 32;
        helpBtn.Dock = DockStyle.Fill;
        helpBtn.Padding = new Padding(4, 2, 4, 2);
        helpBtn.Margin = new Padding(4, 0, 0, 0);
        helpBtn.Click += (_, _) => ShowHelp(HelpTopicKey.Overview);

        footerLinks.Controls.Add(setupBtn, 0, 0);
        footerLinks.Controls.Add(helpBtn, 1, 0);

        footer.Controls.Add(modeCard, 0, 0);
        footer.Controls.Add(footerLinks, 0, 1);

        // Scrollable nav list
        var navScroll = new Panel
        {
            Dock = DockStyle.Fill,
            AutoScroll = true,
            Padding = new Padding(8, 4, 8, 8),
            BackColor = GridHelper.SidebarBack
        };
        var navStack = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1
        };
        navStack.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

        void AddSection(string caption)
        {
            navStack.RowCount++;
            navStack.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            navStack.Controls.Add(new Label
            {
                Text = caption,
                UseMnemonic = false,
                AutoSize = true,
                Font = new Font("Segoe UI", 7.5f, FontStyle.Bold),
                ForeColor = Color.FromArgb(100, 116, 139),
                Margin = new Padding(8, 12, 4, 4)
            }, 0, navStack.RowCount - 1);
        }

        Control AddNavItem(TabPage tab, string label, string iconGlyph)
        {
            var container = new Panel
            {
                Dock = DockStyle.Top,
                Height = 34,
                Margin = new Padding(0, 1, 0, 0),
                BackColor = Color.Transparent
            };

            var btn = new Button
            {
                Dock = DockStyle.Fill,
                Text = $" {iconGlyph}  {label}",
                TextAlign = ContentAlignment.MiddleLeft,
                FlatStyle = FlatStyle.Flat,
                Font = new Font("Segoe UI", 9.5f),
                ForeColor = Color.FromArgb(30, 41, 59),
                BackColor = GridHelper.SidebarBack,
                Cursor = Cursors.Hand,
                Padding = new Padding(6, 0, 0, 0),
                UseMnemonic = false
            };
            btn.FlatAppearance.BorderSize = 0;
            btn.FlatAppearance.MouseOverBackColor = Color.FromArgb(226, 232, 240);
            btn.Click += (_, _) =>
            {
                _tabs.SelectedTab = tab;
                UpdateSidebarSelection();
            };
            _toolTip.SetToolTip(btn, tab.ToolTipText);

            var badge = new Label
            {
                AutoSize = true,
                Font = new Font("Segoe UI", 8f, FontStyle.Bold),
                ForeColor = Color.FromArgb(71, 85, 105),
                BackColor = Color.FromArgb(226, 232, 240),
                Padding = new Padding(5, 1, 5, 1),
                Visible = false,
                Cursor = Cursors.Hand
            };
            badge.Click += (_, _) => _tabs.SelectedTab = tab;

            container.Resize += (_, _) =>
            {
                badge.Location = new Point(
                    Math.Max(0, container.Width - badge.Width - 10),
                    (container.Height - badge.Height) / 2);
            };
            badge.SizeChanged += (_, _) =>
            {
                badge.Location = new Point(
                    Math.Max(0, container.Width - badge.Width - 10),
                    (container.Height - badge.Height) / 2);
            };

            container.Controls.Add(badge);
            container.Controls.Add(btn);
            badge.BringToFront();

            _navButtons[tab] = btn;
            _navBadges[tab] = badge;

            navStack.RowCount++;
            navStack.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            navStack.Controls.Add(container, 0, navStack.RowCount - 1);
            return container;
        }

        AddNavItem(_homeTab, "Home", "\u2302");
        AddSection("EVERYDAY TASKS");
        AddNavItem(_bindTab, "My websites", "\u25C8");
        _sidebarCertItem = AddNavItem(_certTab, "My certificates", "\u25C7");
        AddNavItem(_renewalTab, "Expiring soon", "\u21BB");
        AddNavItem(_backupTab, "Undo a change", "\u21BA");

        // Advanced tools stay tucked away behind IT Pro View so a first-time user sees a calm menu.
        var advancedToggle = new Button
        {
            Text = "  Show advanced tools \u25BE",
            TextAlign = ContentAlignment.MiddleLeft,
            FlatStyle = FlatStyle.Flat,
            Font = new Font("Segoe UI", 9f, FontStyle.Bold),
            ForeColor = Color.FromArgb(71, 85, 105),
            BackColor = GridHelper.SidebarBack,
            Cursor = Cursors.Hand,
            Height = 38,
            Margin = new Padding(0, 8, 0, 2),
            UseMnemonic = false,
            Dock = DockStyle.Top
        };
        advancedToggle.FlatAppearance.BorderSize = 0;
        advancedToggle.FlatAppearance.MouseOverBackColor = Color.FromArgb(226, 232, 240);
        navStack.RowCount++;
        navStack.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        navStack.Controls.Add(advancedToggle, 0, navStack.RowCount - 1);
        _sidebarAdvancedToggle = advancedToggle;

        var advancedItems = new List<Control>
        {
            AddNavItem(_mapTab, "Visitors see", "\u2699"),
            AddNavItem(_coverageTab, "Unsafe addresses", "\u25CE"),
            AddNavItem(_ccsTab, "Shared folder", "\u25A4"),
            AddNavItem(_farmTab, "Other servers", "\u25EB")
        };
        _sidebarAdvancedItems = advancedItems;
        foreach (var item in advancedItems)
            item.Visible = false;
        advancedToggle.Click += (_, _) =>
        {
            var show = !advancedItems[0].Visible;
            foreach (var item in advancedItems)
                item.Visible = show;
            advancedToggle.Text = show ? "  Hide advanced tools \u25B4" : "  Show advanced tools \u25BE";
        };

        navScroll.Controls.Add(navStack);
        sidebar.Controls.Add(navScroll);
        sidebar.Controls.Add(footer);
        sidebar.Controls.Add(brand);
        sidebar.Controls.Add(rightBorder);
        return sidebar;
    }

    private void UpdateSidebarSelection()
    {
        var active = _tabs.SelectedTab ?? _homeTab;
        foreach (var (tab, btn) in _navButtons)
        {
            var isSelected = tab == active;
            btn.BackColor = isSelected ? Color.FromArgb(219, 234, 254) : GridHelper.SidebarBack;
            btn.ForeColor = isSelected ? GridHelper.PrimaryAccent : Color.FromArgb(30, 41, 59);
            btn.Font = new Font("Segoe UI", 9.5f, isSelected ? FontStyle.Bold : FontStyle.Regular);
        }
    }

    private void UpdateSidebarBadges()
    {
        if (!_hasCompletedDiscovery)
            return;

        SetNavBadge(_bindTab, _iisDiscoveryAvailable ? _bindingRows.Count.ToString() : "", neutral: true);
        SetNavBadge(_certTab, _certificateInventoryAvailable ? _certRows.Count.ToString() : "", neutral: true);

        var httpSysIssues = _mappingRows.Count(SslMappingReconciler.IsIssue);
        SetNavBadge(_mapTab, httpSysIssues > 0 ? $"{httpSysIssues}" : "", warn: httpSysIssues > 0);

        var plainHttpIssues = _coverageRows.Count(r => r.Assessment == "No HTTPS" || r.Assessment == "Plain HTTP alongside HTTPS");
        SetNavBadge(_coverageTab, plainHttpIssues > 0 ? $"{plainHttpIssues}" : "", warn: plainHttpIssues > 0);

        var ccsText = _ccsLatest.Availability == CcsAvailability.Enabled ? "On"
            : _ccsLatest.Availability == CcsAvailability.Disabled ? "Off" : "";
        SetNavBadge(_ccsTab, ccsText, good: _ccsLatest.Availability == CcsAvailability.Enabled, neutral: _ccsLatest.Availability != CcsAvailability.Enabled);

        var dueRenewals = _renewalRows.Count(r => r.SortRank is 0 or 1);
        SetNavBadge(_renewalTab, dueRenewals > 0 ? $"{dueRenewals} due" : "", danger: _renewalRows.Any(r => r.SortRank == 0), warn: dueRenewals > 0);

        var backupCount = _backupRows.Count + _ccsSnapshotRows.Count + _ccsFileBackupRows.Count;
        SetNavBadge(_backupTab, backupCount > 0 ? backupCount.ToString() : "", neutral: true);
    }

    private void SetNavBadge(TabPage tab, string text, bool danger = false, bool warn = false, bool good = false, bool neutral = false)
    {
        if (!_navBadges.TryGetValue(tab, out var badge))
            return;

        if (string.IsNullOrWhiteSpace(text))
        {
            badge.Visible = false;
            return;
        }

        badge.Text = text;
        if (danger)
        {
            badge.BackColor = Color.FromArgb(254, 226, 226);
            badge.ForeColor = Color.FromArgb(153, 27, 27);
        }
        else if (warn)
        {
            badge.BackColor = Color.FromArgb(254, 243, 199);
            badge.ForeColor = Color.FromArgb(146, 64, 14);
        }
        else if (good)
        {
            badge.BackColor = Color.FromArgb(220, 252, 231);
            badge.ForeColor = Color.FromArgb(22, 101, 52);
        }
        else
        {
            badge.BackColor = Color.FromArgb(226, 232, 240);
            badge.ForeColor = Color.FromArgb(51, 65, 85);
        }
        badge.Visible = true;
    }

    private void UpdateFindingsButtonStyle()
    {
        var active = _detailedFindings.Where(f => !f.SuppressionActive).ToList();
        var critical = active.Count(f => f.Severity.Equals("Critical", StringComparison.OrdinalIgnoreCase));
        var warning = active.Count(f => f.Severity.Equals("Warning", StringComparison.OrdinalIgnoreCase));

        if (critical > 0)
        {
            GridHelper.StyleDangerButton(_healthFindings, minWidth: 112);
            _healthFindings.Font = new Font(SystemFonts.DefaultFont, FontStyle.Bold);
        }
        else if (warning > 0)
        {
            GridHelper.StyleButton(_healthFindings, minWidth: 108);
            _healthFindings.BackColor = Color.FromArgb(255, 251, 235);
            _healthFindings.ForeColor = Color.FromArgb(146, 64, 14);
            _healthFindings.FlatAppearance.BorderColor = Color.FromArgb(252, 211, 77);
            _healthFindings.Font = new Font(SystemFonts.DefaultFont, FontStyle.Bold);
        }
        else
        {
            GridHelper.StyleButton(_healthFindings, minWidth: 102);
            _healthFindings.Font = SystemFonts.DefaultFont;
        }
    }

    private void ApplyResumeState()
    {
        if (_resumeState is null) return;

        _tabs.SelectedTab = _resumeState.TabKey switch
        {
            "bindings" => _bindTab,
            "certificates" => _certTab,
            "mappings" => _mapTab,
            "central-store" => _ccsTab,
            "renewals" => _renewalTab,
            "backups" => _backupTab,
            "multi-server" => _farmTab,
            "http-coverage" => _coverageTab,
            _ => _homeTab
        };

        if (!string.IsNullOrWhiteSpace(_resumeState.SiteName) &&
            !string.IsNullOrWhiteSpace(_resumeState.BindingInformation))
        {
            if (_tabs.SelectedTab == _bindTab)
            {
                SelectRow(_bindings, (BindingRecord b) =>
                    string.Equals(b.SiteName, _resumeState.SiteName, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(b.BindingInformation, _resumeState.BindingInformation, StringComparison.OrdinalIgnoreCase));
            }
            else if (_tabs.SelectedTab == _renewalTab)
            {
                SelectRow(_renewal, (RenewalRow r) =>
                    string.Equals(r.SiteName, _resumeState.SiteName, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(r.BindingInformation, _resumeState.BindingInformation, StringComparison.OrdinalIgnoreCase));
            }
        }

        _resumeApplied = true;
    }

    private void ShowFullText(string title, string text)
    {
        using var dlg = new TextReportDialog(title, title, text);
        dlg.ShowDialog(this);
    }

    private void OpenFolderInExplorer(string path, string label)
    {
        if (string.IsNullOrWhiteSpace(path) || !Directory.Exists(path))
        {
            Refuse($"{label} does not exist yet:\n{path}", "Folder not found");
            return;
        }
        try { Process.Start(new ProcessStartInfo("explorer.exe", $"\"{path}\"") { UseShellExecute = true }); }
        catch (Exception ex) { Refuse(ex.Message, "Could not open folder"); }
    }

    private BindingRecord? SelectedBinding() => _bindings.CurrentRow?.DataBoundItem as BindingRecord;

    private void Notify(string text, string title) =>
        MessageBox.Show(this, text, title, MessageBoxButtons.OK, MessageBoxIcon.Information);

    private void Refuse(string text, string title) =>
        MessageBox.Show(this, text, title, MessageBoxButtons.OK, MessageBoxIcon.Warning);

    private bool Confirm(string title, string text) =>
        MessageBox.Show(this, text, title, MessageBoxButtons.YesNo, MessageBoxIcon.Warning) == DialogResult.Yes;

    private bool CanChangeBinding() => CanChange("making IIS changes");

    private bool CanChangeCcs() => CanChange("changing the central certificate store");

    private bool CanChange(string blockedAction)
    {
        if (_ccsBusy) return false;
        if (_siteMigrationBusy)
        {
            Refuse($"A website migration is running. Wait for it to finish before {blockedAction}.", "Website migration in progress");
            return false;
        }
        if (_rollingBack)
        {
            Refuse($"A rollback is running. Wait for it to finish before {blockedAction}.", "Rollback in progress");
            return false;
        }
        return RequireAdmin();
    }

    private bool RequireAdmin()
    {
        if (IsAdministrator()) return true;
        if (MessageBox.Show(
                this,
                "This operation requires Administrator privileges. Relaunch MicroIIS-Care as Administrator now?",
                "Administrator required",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning) == DialogResult.Yes)
        {
            RelaunchAsAdministrator();
        }
        return false;
    }

    private void RelaunchAsAdministrator()
    {
        try
        {
            var exe = Environment.ProcessPath;
            if (string.IsNullOrWhiteSpace(exe))
                return;

            var selectedBinding = SelectedBinding();
            var selectedRenewal = _renewal.CurrentRow?.DataBoundItem as RenewalRow;
            var siteName = _tabs.SelectedTab == _renewalTab
                ? selectedRenewal?.SiteName ?? ""
                : selectedBinding?.SiteName ?? "";
            var bindingInformation = _tabs.SelectedTab == _renewalTab
                ? selectedRenewal?.BindingInformation ?? ""
                : selectedBinding?.BindingInformation ?? "";
            var resumeState = new UiResumeState(
                _tabs.SelectedTab == _bindTab ? "bindings"
                : _tabs.SelectedTab == _certTab ? "certificates"
                : _tabs.SelectedTab == _mapTab ? "mappings"
                : _tabs.SelectedTab == _ccsTab ? "central-store"
                : _tabs.SelectedTab == _renewalTab ? "renewals"
                : _tabs.SelectedTab == _backupTab ? "backups"
                : _tabs.SelectedTab == _farmTab ? "multi-server"
                : _tabs.SelectedTab == _coverageTab ? "http-coverage"
                : "overview",
                siteName,
                bindingInformation,
                _easyMode);
            var startInfo = new ProcessStartInfo(exe)
            {
                UseShellExecute = true,
                Verb = "runas"
            };
            startInfo.ArgumentList.Add("--ui-resume");
            startInfo.ArgumentList.Add(Convert.ToBase64String(System.Text.Json.JsonSerializer.SerializeToUtf8Bytes(resumeState)));
            if (Process.Start(startInfo) is null)
                throw new InvalidOperationException("Windows did not start the elevated application.");
            Close();
        }
        catch (Exception ex)
        {
            Refuse($"Could not relaunch elevated: {ex.Message}", "Elevation cancelled or failed");
        }
    }

    private static bool IsAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    private sealed record WriteReport(bool Ok, string Error, string Detail, string? BackupRecord);

    private static WriteReport FromCcs(CcsFileResult result) =>
        new(result.Ok, result.Error, result.Detail, result.Backup?.RecordName);

    private async Task RunGuardedWriteAsync(
        string status,
        Func<WriteReport> write,
        string failurePrefix,
        string failureTitle,
        string doneTitle,
        string[] notes,
        Func<Task<string[]>>? verify = null,
        JournalRequest? journal = null)
    {
        _ccsBusy = true;
        _ccs.Invalidate();
        UpdateActionButtons();
        _status.Text = status;

        try
        {
            var result = await Task.Run(write);
            if (IsDisposed) return;

            if (!result.Ok)
            {
                var text = failurePrefix.Length == 0 ? result.Error : failurePrefix + Environment.NewLine + result.Error;
                MessageBox.Show(this, text, failureTitle, MessageBoxButtons.OK, MessageBoxIcon.Error);
                _status.Text = failureTitle + ".";
                if (journal is not null)
                    ChangeJournalService.Record(journal.Action, journal.Target, text, "Not applied.", false);
                return;
            }

            var refreshed = false;
            if (_refreshing)
                _refreshPending = true;
            else
            {
                await RunDiscoveryAsync();
                refreshed = true;
            }

            var lines = notes;
            if (verify is not null)
            {
                try { lines = [.. notes, .. await verify()]; }
                catch (Exception ex) { lines = [.. notes, $"TLS verification could not run: {ex.Message}"]; }
            }

            if (journal is not null)
            {
                var verification = verify is null
                    ? "Applied. The inventory was re-read; live TLS was not probed."
                    : string.Join(" ", lines);
                ChangeJournalService.Record(journal.Action, journal.Target, result.Detail, verification, true);
            }

            _status.Text = result.Detail;
            var msgLines = new List<string> { result.Detail };
            if (result.BackupRecord is { Length: > 0 } record)
                msgLines.Add($"Backup record: {record}");
            msgLines.Add(refreshed ? "The store inventory was re-read." : "The running refresh will show the new state when it finishes.");
            msgLines.AddRange(lines);
            Notify(string.Join(Environment.NewLine + Environment.NewLine, msgLines), doneTitle);
        }
        catch (Exception ex)
        {
            if (IsDisposed) return;
            MessageBox.Show(this, ex.Message, failureTitle, MessageBoxButtons.OK, MessageBoxIcon.Error);
            _status.Text = failureTitle + ".";
            if (journal is not null)
                ChangeJournalService.Record(journal.Action, journal.Target, ex.Message, "Not applied.", false);
        }
        finally
        {
            _ccsBusy = false;
            if (!IsDisposed)
            {
                UpdateActionButtons();
                if (_refreshPending && !_refreshing)
                {
                    _refreshPending = false;
                    RefreshData();
                }
            }
        }
    }

    private async void RunReadinessCheck()
    {
        if (_readinessBusy) return;

        _readinessBusy = true;
        UpdateActionButtons();
        _status.Text = "Checking this computer's setup. Please wait…";
        try
        {
            var report = await Task.Run(() => _readinessCheck.Run(_settings));
            if (IsDisposed) return;

            var body = string.Join(
                Environment.NewLine + Environment.NewLine,
                report.Checks.Select(check =>
                    $"{check.Status.ToUpperInvariant()} — {check.Name}{Environment.NewLine}" +
                    $"{check.Detail}" +
                    (check.NextStep.Length > 0 ? $"{Environment.NewLine}Next: {check.NextStep}" : "")));

            using var dialog = new TextReportDialog(
                "System Readiness Check",
                $"{report.Summary} Folder write checks use temporary files that are deleted immediately.",
                body);
            dialog.ShowDialog(this);
            _status.Text = $"Setup check finished: {report.Summary}";
        }
        catch (Exception ex)
        {
            if (!IsDisposed)
            {
                Refuse($"The setup check could not complete: {ex.Message}", "System readiness check failed");
                _status.Text = "The setup check could not finish.";
            }
        }
        finally
        {
            _readinessBusy = false;
            if (!IsDisposed) UpdateActionButtons();
        }
    }

    private sealed record JournalRequest(string Action, string Target);

    private void ShowChangeJournal()
    {
        using var dlg = new JournalDialog();
        dlg.ShowDialog(this);
    }

    private void OpenTlsHardening()
    {
        using var dlg = new TlsHardeningDialog(IsAdministrator(), _settings.BackupFolder,
            (action, target, detail, ok, verification) =>
                ChangeJournalService.Record(action, target, detail, verification, ok));
        dlg.ShowDialog(this);

        if (!dlg.Changed) return;
        _status.Text = "TLS settings changed. Restart IIS or Windows, then verify TLS.";
        RefreshHealthFindings();
    }

    private void OpenCisChecklist()
    {
        using var dlg = new CisBenchmarkDialog(IsAdministrator(), _settings.BackupFolder,
            (action, target, detail, ok, verification) =>
                ChangeJournalService.Record(action, target, detail, verification, ok));
        dlg.ShowDialog(this);

        if (!dlg.Applied) return;
        _status.Text = "CIS IIS 10 controls applied. Check the result text for any control that still does not match.";
        RefreshHealthFindings();
    }

    private async Task RefreshIisPatchFeedAsync()
    {
        await _iisPatch.RefreshOnlineAsync();
        if (IsDisposed) return;
        RefreshHealthFindings();
        UpdateDashboard();
    }

    private void OpenIisPatchCheck()
    {
        using var dlg = new IisPatchCheckDialog(_iisPatch, _iisPatch.Check());
        dlg.ShowDialog(this);
        RefreshHealthFindings();
        UpdateDashboard();
    }

    private void OpenBaselineDrift()
    {
        using var dlg = new BaselineDriftDialog(() =>
            new BaselineCurrentState(_bindingRows, _plainHttpRows, _rawMappings, _ccsLatest));
        dlg.ShowDialog(this);
    }

    private void ExportChangeJournal()
    {
        using var dlg = new SaveFileDialog
        {
            Title = "Export change journal",
            Filter = "CSV Journal (*.csv)|*.csv|JSON Journal (*.json)|*.json",
            FileName = $"IIS-SSL-Change-Journal-{Environment.MachineName}-{DateTime.Now:yyyyMMdd-HHmm}"
        };

        if (dlg.ShowDialog(this) != DialogResult.OK) return;

        var (ok, count, error) = ChangeJournalService.Export(dlg.FileName);
        if (!ok)
        {
            MessageBox.Show(this, error, "Journal export failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return;
        }

        Notify($"Exported {count} journal entr{(count == 1 ? "y" : "ies")} to:\n{dlg.FileName}", "Journal exported");
    }

    private void ExportPdfReport() =>
        SaveAndExportReport(
            "Export PDF audit & fix report",
            "PDF Compliance & Fix Report (*.pdf)|*.pdf",
            $"MicroIIS-Care-Audit-Report-{Environment.MachineName}-{DateTime.Now:yyyyMMdd-HHmm}.pdf");

    private void ExportReport() =>
        SaveAndExportReport(
            "Export diagnostic & compliance report",
            "PDF Compliance & Fix Report (*.pdf)|*.pdf|HTML Report (*.html)|*.html|CSV Bindings Report (*.csv)|*.csv|JSON Snapshot (*.json)|*.json",
            $"IIS-SSL-Report-{Environment.MachineName}-{DateTime.Now:yyyyMMdd-HHmm}");

    private void SaveAndExportReport(string title, string filter, string defaultFileName)
    {
        using var dlg = new SaveFileDialog
        {
            Title = title,
            Filter = filter,
            FileName = defaultFileName
        };

        if (dlg.ShowDialog(this) != DialogResult.OK) return;

        var snapshot = BuildSnapshotInput();

        try
        {
            var ext = Path.GetExtension(dlg.FileName).ToLowerInvariant();
            if (ext == ".pdf")
            {
                var pdfInput = PdfReportService.BuildFullInput(
                    snapshot,
                    _detailedFindings,
                    patchResult: null,
                    cisItems: null,
                    _coverageRows,
                    new BaselineCurrentState(_bindingRows, _plainHttpRows, _rawMappings, _ccsLatest),
                    _farmRows);
                PdfReportService.Export(dlg.FileName, pdfInput);

                var open = MessageBox.Show(
                    this,
                    $"Exported PDF compliance & fix report to:\n{dlg.FileName}\n\nOpen the PDF report now?",
                    "PDF report saved",
                    MessageBoxButtons.YesNo,
                    MessageBoxIcon.Information);
                if (open == DialogResult.Yes)
                {
                    try
                    {
                        Process.Start(new ProcessStartInfo(dlg.FileName) { UseShellExecute = true });
                    }
                    catch (Exception openEx)
                    {
                        Notify($"Saved PDF to:\n{dlg.FileName}\n\nCould not launch default PDF viewer: {openEx.Message}", "PDF saved");
                    }
                }
                return;
            }

            if (ext == ".json")
                ReportExportService.ExportJson(dlg.FileName, snapshot);
            else if (ext == ".csv")
                ReportExportService.ExportCsv(dlg.FileName, snapshot);
            else
                ReportExportService.ExportHtml(dlg.FileName, snapshot);

            Notify($"Exported report to:\n{dlg.FileName}", "Export complete");
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "Export failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private ReportExportService.SnapshotInput BuildSnapshotInput() =>
        new(
            DateTime.Now,
            Environment.MachineName,
            _bindingRows,
            _mappingRows,
            _certRows,
            _ccsLatest,
            _ccsRows,
            _ccsFileRows,
            _renewalRows,
            _detailedFindings.Select(f => $"[{f.Severity}] {f.Message}").ToList());

    private async void ExportDiagnosticsBundle() => await ExportDiagnosticsBundleAsync(anonymizeForSupport: false);

    private void ExportDiagnosticsBundle(bool anonymizeForSupport) => _ = ExportDiagnosticsBundleAsync(anonymizeForSupport);

    private async Task ExportDiagnosticsBundleAsync(bool anonymizeForSupport)
    {
        using var dlg = new SaveFileDialog
        {
            Title = anonymizeForSupport
                ? "Export anonymized support diagnostics bundle (.zip)"
                : "Export compliance & diagnostics bundle (.zip)",
            Filter = "ZIP Archive (*.zip)|*.zip",
            FileName = anonymizeForSupport
                ? $"MicroIIS-Care-Support-Sanitized-{DateTime.Now:yyyyMMdd-HHmm}.zip"
                : $"MicroIIS-Care-Diagnostics-{Environment.MachineName}-{DateTime.Now:yyyyMMdd-HHmm}.zip"
        };

        if (dlg.ShowDialog(this) != DialogResult.OK) return;

        var snapshot = BuildSnapshotInput();
        var warnings = _settingsLoadWarning.Length > 0 ? new[] { _settingsLoadWarning } : Array.Empty<string>();
        _status.Text = anonymizeForSupport
            ? "Scrubbing internal names & packaging support bundle…"
            : "Packaging diagnostics bundle…";

        var result = await Task.Run(() =>
            DiagnosticsBundleService.Export(dlg.FileName, snapshot, _settings, extraWarnings: warnings, anonymizeForSupport: anonymizeForSupport));

        if (IsDisposed) return;

        if (!result.Ok)
        {
            _status.Text = "Diagnostics bundle export failed.";
            MessageBox.Show(this, result.Error, "Bundle export failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return;
        }

        _status.Text = $"Diagnostics bundle saved: {result.ZipPath}";
        var warnNote = result.Warnings.Count > 0
            ? $"{Environment.NewLine}{Environment.NewLine}Notes:{Environment.NewLine}" + string.Join(Environment.NewLine, result.Warnings)
            : "";

        Notify(
            $"Exported {result.IncludedFiles.Count} files to:\n{result.ZipPath}\n\n" +
            $"Contents: {string.Join(", ", result.IncludedFiles)}" + warnNote,
            "Diagnostics bundle exported");
    }

    private void OpenSettings()
    {
        using var dlg = new SettingsDialog(_settings);
        if (dlg.ShowDialog(this) != DialogResult.OK) return;

        var replaceInvalidFile = _settingsLoadWarning.Length > 0;
        if (replaceInvalidFile &&
            !Confirm(
                "Preserve and replace unreadable settings?",
                $"{_settingsLoadWarning}{Environment.NewLine}{Environment.NewLine}" +
                "Saving will preserve a copy of the unreadable file before replacing it. If MicroIIS-Care cannot preserve it, the save will be refused. Continue?"))
        {
            return;
        }

        var (ok, error) = _settingsService.Save(dlg.ResultSettings, replaceInvalidFile);
        if (!ok)
        {
            MessageBox.Show(this, error, "Settings could not be saved", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        _settings = dlg.ResultSettings;
        GridHelper.HighContrastLargeMode = _settings.AccessibilityLargeHighContrast;
        GridHelper.ApplyAccessibilityIfEnabled(this);
        _settingsLoadWarning = "";
        _backup = new BackupService(_settings.BackupFolder);
        _ccsFileService = new CcsFileService(_backup);
        _renewalRuns = new RenewalRunService(backupService: _backup);
        _backupLabel.Text = $"Saved changes folder: {_backup.BackupFolder}";
        _handoffCaption.Text = $"New certificate files folder: {_settings.HandoffFolder}";
        _farmServersBox.Text = string.IsNullOrWhiteSpace(_settings.RemoteServers) ? Environment.MachineName : _settings.RemoteServers;
        ConfigureHandoffWatcher();
        ConfigureTrayMonitor();
        MsrcPatchFeedClient.ReloadProxySettings();
        RefreshData();
    }

    private void ConfigureTrayMonitor()
    {
        if (!_settings.MinimizeToTrayMonitor)
        {
            _trayTimer.Stop();
            if (_trayIcon is not null)
                _trayIcon.Visible = false;
            return;
        }

        if (_trayIcon is null)
        {
            var menu = new ContextMenuStrip();
            menu.Items.Add("Open MicroIIS-Care", null, (_, _) =>
            {
                Show();
                WindowState = FormWindowState.Normal;
                Activate();
            });
            menu.Items.Add("Check Websites & Patches Now", null, (_, _) =>
            {
                RefreshData();
                _ = RefreshIisPatchFeedAsync();
            });
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("Exit", null, (_, _) =>
            {
                _allowRealExit = true;
                Close();
            });

            _trayIcon = new NotifyIcon
            {
                Text = $"{AppInfo.ProductName} V{AppInfo.Version}",
                Icon = Icon ?? SystemIcons.Shield,
                ContextMenuStrip = menu
            };
            _trayIcon.DoubleClick += (_, _) =>
            {
                Show();
                WindowState = FormWindowState.Normal;
                Activate();
            };
        }

        _trayIcon.Visible = true;
        _trayTimer.Start();
    }

    private void OnTrayMonitorTick()
    {
        RefreshData();
        _ = RefreshIisPatchFeedAsync();

        if (_trayIcon is null || !_trayIcon.Visible || Visible)
            return;

        var crit = _detailedFindings.Count(f => !f.SuppressionActive && f.Severity.Equals("Critical", StringComparison.OrdinalIgnoreCase));
        if (crit > 0)
        {
            _trayIcon.ShowBalloonTip(
                5000,
                $"{AppInfo.ProductName} Alert",
                $"{crit} urgent SSL or IIS security issue(s) need attention. Double-click to inspect.",
                ToolTipIcon.Warning);
        }
    }

    private void ConfigureHandoffWatcher()
    {
        _handoffDebounce.Stop();
        _handoffWatcher?.Dispose();
        _handoffWatcher = null;

        var folder = _settings.HandoffFolder;
        if (string.IsNullOrWhiteSpace(folder) || !Directory.Exists(folder))
            return;

        try
        {
            var watcher = new FileSystemWatcher(folder)
            {
                IncludeSubdirectories = false,
                NotifyFilter = NotifyFilters.FileName | NotifyFilters.LastWrite | NotifyFilters.CreationTime,
                EnableRaisingEvents = true
            };
            void Queue(object? _, FileSystemEventArgs args)
            {
                var ext = Path.GetExtension(args.Name ?? "");
                if (!ext.Equals(".pfx", StringComparison.OrdinalIgnoreCase) &&
                    !ext.Equals(".p12", StringComparison.OrdinalIgnoreCase))
                    return;

                if (IsDisposed || !IsHandleCreated) return;
                BeginInvoke(() =>
                {
                    if (IsDisposed) return;
                    _pendingHandoffNotice = Path.GetFileName(args.Name ?? "new certificate");
                    _handoffDebounce.Stop();
                    _handoffDebounce.Start();
                });
            }
            watcher.Created += Queue;
            watcher.Changed += Queue;
            watcher.Renamed += Queue;
            _handoffWatcher = watcher;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            // Watching the folder is convenience-only; manual F5 refresh always reads it.
        }
    }

    private void OnHandoffWatcherTick()
    {
        _handoffDebounce.Stop();
        if (IsDisposed || _refreshing || _ccsBusy)
            return;

        var inventory = _renewalHandoff.Read(_settings.HandoffFolder);
        _handoffInventory = inventory;
        GridHelper.Bind(_handoffGrid, inventory.Files);
        _handoffCaption.Text = inventory.FolderExists
            ? $"New certificate files folder ({inventory.Folder}): {inventory.Files.Count} file(s), {inventory.Files.Count(f => f.Usable)} ready to use"
            : inventory.Error;
        UpdateRenewalPosture();
        UpdateActionButtons();

        if (!string.IsNullOrWhiteSpace(_pendingHandoffNotice))
        {
            _status.Text = $"New certificate file detected ({_pendingHandoffNotice}). Open 'Expiring soon' to review and apply it.";
            _pendingHandoffNotice = "";
        }
    }

    private void OpenRestoreSnapshotDialog()
    {
        using var dlg = new SiteSnapshotRestoreDialog(_backup, IsAdministrator());
        if (dlg.ShowDialog(this) == DialogResult.OK || dlg.Restored)
            RefreshData();
    }

    private void OpenExpiryRoadmap()
    {
        using var dlg = new ExpiryRoadmapDialog(_renewalRows, OpenBatchRenewal);
        dlg.ShowDialog(this);
    }

    private void ShowAppErrorLogs()
    {
        using var dlg = new AppLogViewerDialog();
        dlg.ShowDialog(this);
    }

    private void ToggleAccessibilityMode()
    {
        var updated = (_settings with { AccessibilityLargeHighContrast = !_settings.AccessibilityLargeHighContrast }).Normalized();
        var res = _settingsService.Save(updated);
        if (res.Ok)
            _settings = updated;

        GridHelper.HighContrastLargeMode = updated.AccessibilityLargeHighContrast;
        GridHelper.ApplyAccessibilityIfEnabled(this);
        Notify(
            updated.AccessibilityLargeHighContrast
                ? "Large-Text / High-Contrast Accessibility Mode is ON. Fonts and borders were boosted (restart MICRO to reset back cleanly when turning off)."
                : "Large-Text / High-Contrast Accessibility Mode turned OFF (restart MICRO to restore compact default sizing).",
            "Accessibility preference saved");
    }

    private void OpenScheduledAuditDialog()
    {
        using var dlg = new ScheduledAuditDialog(IsAdministrator());
        dlg.ShowDialog(this);
        RefreshAutoSchedulePillAsync();
    }

    private void OpenServerSafetyPreset()
    {
        using var dlg = new ServerSafetyPresetDialog(
            IsAdministrator(),
            _settings.BackupFolder,
            (action, target, detail, ok, verification) =>
                ChangeJournalService.Record(action, target, detail, verification, ok));
        dlg.ShowDialog(this);
        if (dlg.Changed)
            RefreshData();
    }

    private void OpenExternalReachabilityCheck()
    {
        using var dlg = new ExternalReachabilityDialog(_bindingRows, SelectedBinding());
        dlg.ShowDialog(this);
    }

    private void OpenAcmeDialog(BindingRecord? preselected = null)
    {
        using var dlg = new AcmeCertificateDialog(
            _iis,
            _tlsProbe,
            _backup,
            _bindingRows,
            _plainHttpRows,
            IsAdministrator(),
            (action, target, detail, ok, verification) =>
                ChangeJournalService.Record(action, target, detail, verification, ok),
            preselected ?? SelectedBinding());
        dlg.ShowDialog(this);
        if (dlg.AnyChangeApplied)
            RefreshData();
    }

    private void OpenCommandPalette()
    {
        var commands = new List<QuickCommand>
        {
            new("Check IIS Security Patches & Install Updates…", "Security", "cve cvss windows update patch msu", OpenIisPatchCheck),
            new("Add or Replace a Certificate (3-Step Wizard)…", "Certificates", "pfx wizard install ssl", () => OpenEasyCertificateWizard()),
            new("Get Free Let's Encrypt / ACME Certificate…", "Certificates", "acme dns-01 http-01 eab free cert", () => OpenAcmeDialog()),
            new("Create Self-Signed Test Certificate…", "Certificates", "self signed test localhost san", () => OpenCreateSelfSignedDialog()),
            new("Fix a Problem Step by Step…", "Home", "guided assistant help broken ssl", OpenGuidedAssistant),
            new("Problems List (Findings)…", "Diagnostics", "findings errors warnings issues", ShowHealthFindings),
            new("Verify TLS Live (All Websites)", "Diagnostics", "tls sni handshake verify probe", VerifyTlsAll),
            new("Check All Chains Online (CRL/OCSP)…", "Diagnostics", "crl ocsp revocation chain online", CheckAllRevocationOnline),
            new("Audit TLS Protocols & Ciphers (Selected)…", "Diagnostics", "tls 1.0 1.1 cipher suite audit", AuditSelectedBindingTls),
            new("Check External Reachability (DNS / Firewall / TLS)…", "Diagnostics", "dns port 443 firewall nat external", OpenExternalReachabilityCheck),
            new("Clean Up ALL Expired Unused Certificates…", "Certificates", "cleanup purge expired archive cert", CleanAllExpiredUnusedCerts),
            new("Move Website Content Folder…", "Actions", "move migrate drive robocopy physical path", () => _ = MoveSelectedWebsiteContentAsync()),
            new("Export Whole Website Snapshot (.zip)…", "Export", "snapshot backup clone zip website files manifest", () => _ = ExportSelectedWebsiteSnapshotAsync()),
            new("Restore / Clone Website Snapshot (.zip)…", "Actions", "restore import clone zip snapshot sha256", OpenRestoreSnapshotDialog),
            new("Certificate Expiry Roadmap (30/60/90d)…", "Renewals", "expiry timeline cluster roadmap stagger", OpenExpiryRoadmap),
            new("Export Anonymized Support Bundle (.zip)…", "Export", "sanitize redact anonymize support zip bundle", () => ExportDiagnosticsBundle(anonymizeForSupport: true)),
            new("View Application Error Logs…", "Help", "app log crash diagnostic errors", ShowAppErrorLogs),
            new("Toggle Large Text / High-Contrast Mode", "View", "accessibility font contrast high contrast", ToggleAccessibilityMode),
            new("Apply Recommended Server Security Pack…", "Hardening", "tls schannel cis recommended pack", OpenServerSafetyPreset),
            new("CIS IIS 10 Hardening Checklist…", "Hardening", "cis benchmark applicationhost config", OpenCisChecklist),
            new("Harden TLS / Cipher Suites (SCHANNEL)…", "Hardening", "tls 1.2 1.3 cipher rc4 schannel", OpenTlsHardening),
            new("Automatic Daily Audits & ACME Auto-Renewal…", "Automation", "task scheduler cron renew-acme webhook", OpenScheduledAuditDialog),
            new("Saved Baseline & Drift…", "Diagnostics", "baseline drift snapshot compare", OpenBaselineDrift),
            new("View Change Journal…", "Audit", "journal log history audit sha256", ShowChangeJournal),
            new("Fix All Safe Problems (Auto-Pilot)…", "Actions", "auto pilot batch fix all safe issues", OpenBatchFixWizard),
            new("Save Beautiful PDF Audit & Fix Report…", "Export", "pdf executive summary problems fix guide report", ExportPdfReport),
            new("Export Compliance Report / Diagnostics Bundle…", "Export", "pdf csv html json zip report bundle", ExportReport),
            new("Run System Readiness Check…", "Help", "readiness admin iis permissions", RunReadinessCheck),
            new("Toggle Demo / Practice Mode", "View", "demo sample practice mode", ToggleDemoMode),
            new("Switch Simple View / IT Pro View", "View", "easy simple pro mode tabs", ToggleViewMode),
            new("Check Websites Now (Refresh IIS)", "Actions", "refresh scan iis f5", RefreshData),
            new("Open Tab: Home", "Navigation", "home overview dashboard", () => _tabs.SelectedTab = _homeTab),
            new("Open Tab: My Websites (HTTPS Bindings)", "Navigation", "bindings sites ports sni", () => _tabs.SelectedTab = _bindTab),
            new("Open Tab: My Certificates", "Navigation", "certificates store localmachine", () => _tabs.SelectedTab = _certTab),
            new("Open Tab: What Visitors See (HTTP.sys)", "Navigation", "http.sys netsh sslcert mappings", () => _tabs.SelectedTab = _mapTab),
            new("Open Tab: Shared Folder (CCS)", "Navigation", "ccs central certificate store", () => _tabs.SelectedTab = _ccsTab),
            new("Open Tab: Expiring Soon (Renewals)", "Navigation", "renewals expiring handoff", () => _tabs.SelectedTab = _renewalTab),
            new("Open Tab: Undo a Change (Backups)", "Navigation", "backups rollback undo restore", () => _tabs.SelectedTab = _backupTab),
            new("Open Tab: Other Servers (Farm)", "Navigation", "farm multi server drift", () => _tabs.SelectedTab = _farmTab),
            new("Open Tab: Unsafe Web Addresses (HTTP Coverage)", "Navigation", "http coverage plain http redirect hsts", () => _tabs.SelectedTab = _coverageTab),
            new("Open Help & Documentation…", "Help", "help f1 manual docs", () => ShowHelp(HelpTopicKey.Overview))
        };

        using var dlg = new CommandPaletteDialog(commands);
        if (dlg.ShowDialog(this) == DialogResult.OK)
            dlg.SelectedCommand?.Execute();
    }
}
