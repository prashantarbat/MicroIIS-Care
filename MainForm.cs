using System.Diagnostics;
using System.Security;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;
using MicronIISSSLManager.UI;

namespace MicronIISSSLManager;

public sealed partial class MainForm : Form
{
    private readonly IisService _iis = new();
    private readonly IisSiteMigrationService _siteMigration = new();
    private readonly CertificateService _certs = new();
    private readonly HttpSysService _httpSys = new();
    private readonly TlsProbeService _tlsProbe = new();
    private readonly RollbackService _rollback = new();
    private readonly CcsService _ccs = new();
    private readonly CcsAdminService _ccsAdmin = new();
    private RenewalRunService _renewalRuns = new();
    private readonly RenewalHandoffService _renewalHandoff = new();
    private readonly AppSettingsService _settingsService = new();
    private readonly FarmInventoryService _farmService = new();
    private readonly ReadinessCheckService _readinessCheck = new();

    private AppSettings _settings;
    private string _settingsLoadWarning = "";
    private BackupService _backup;
    private CcsFileService _ccsFileService;

    private readonly TabControl _tabs = new() { Dock = DockStyle.Fill, ShowToolTips = true };
    private readonly TabPage _homeTab = new("Overview");
    private readonly TabPage _bindTab = new("IIS Bindings");
    private readonly TabPage _certTab = new("Certificates");
    private readonly TabPage _mapTab = new("What Windows Serves");
    private readonly TabPage _ccsTab = new("Central Store");
    private readonly TabPage _renewalTab = new("Renewals");
    private readonly TabPage _backupTab = new("Backups & Restore");
    private readonly TabPage _farmTab = new("Multi-Server");

    private readonly Label _dashboardHealth = new();
    private readonly Label _dashboardBindings = new();
    private readonly Label _dashboardFindings = new();
    private readonly Label _dashboardRenewals = new();
    private readonly Label _dashboardCertificates = new();
    private readonly Label _dashboardActivity = new();
    private readonly ProgressBar _dashboardProgress = new()
    {
        Style = ProgressBarStyle.Marquee,
        MarqueeAnimationSpeed = 24,
        Width = 180,
        Height = 18,
        Visible = false
    };

    private readonly DataGridView _bindings = new();
    private readonly DataGridView _certificates = new();
    private readonly DataGridView _mappings = new();
    private readonly DataGridView _ccsBindings = new();
    private readonly DataGridView _ccsFiles = new();
    private readonly DataGridView _renewal = new();
    private readonly DataGridView _handoffGrid = new();
    private readonly DataGridView _backups = new();
    private readonly DataGridView _ccsSnapshots = new();
    private readonly DataGridView _ccsFileBackups = new();
    private readonly DataGridView _farmGrid = new();

    private TextBox _bindFilter = null!;
    private TextBox _certFilter = null!;
    private readonly CheckBox _certUnusedOnly = new() { Text = "Unused / expired only", AutoSize = true };
    private TextBox _mapFilter = null!;
    private readonly CheckBox _hideDevHttpSys = new() { Text = "Hide IIS Express / dev (44300–44399)", AutoSize = true };
    private readonly CheckBox _httpSysIssuesOnly = new() { Text = "Issues only", AutoSize = true };
    private TextBox _ccsFileFilter = null!;
    private TextBox _renewalFilter = null!;
    private TextBox _farmFilter = null!;
    private readonly TextBox _farmServersBox = new() { Width = 420, PlaceholderText = "e.g. localhost, web02, web03.corp.local (comma-separated)" };

    private readonly Label _mappingState = new();
    private readonly Label _ccsStatus = new();
    private readonly Label _renewalState = new();
    private readonly Label _handoffCaption = new();
    private readonly Label _backupLabel = new();
    private readonly Label _farmState = new();
    private readonly Label _status = new();
    private readonly ToolTip _toolTip = new();

    private readonly Button _refresh = new();
    private readonly Button _import = new();
    private readonly Button _assign = new();
    private readonly Button _verify = new();
    private readonly Button _verifySelected = new();
    private readonly Button _healthFindings = new();
    private readonly Button _exportReport = new();
    private readonly Button _settingsBtn = new();
    private readonly Button _relaunchAdmin = new();

    private readonly Button _certDetails = new();
    private readonly Button _removeUnusedCert = new();
    private readonly Button _openCsrCerts = new();
    private readonly Button _convertSslMode = new();
    private readonly Button _restartSite = new();
    private readonly Button _auditProtocols = new();

    private readonly Button _syncHttpSys = new();
    private readonly Button _deleteOrphanMapping = new();

    private readonly Button _ccsConfigure = new();
    private readonly Button _ccsDisable = new();
    private readonly Button _ccsRefreshCcs = new();
    private readonly Button _ccsImportFile = new();
    private readonly Button _fixCcsFileName = new();
    private readonly Button _removeCcsFile = new();

    private readonly Button _planRenewal = new();
    private readonly Button _renewNow = new();
    private readonly Button _renewBatch = new();
    private readonly Button _runAcme = new();
    private readonly Button _openHandoff = new();

    private readonly Button _restore = new();
    private readonly Button _pruneBackups = new();
    private readonly Button _openBackupFolder = new();
    private readonly Button _restoreCcsSnapshot = new();
    private readonly Button _restoreCcsFile = new();

    private readonly Button _auditFarm = new();
    private readonly Button _exportFarmCsv = new();

    private IReadOnlyList<BindingRecord> _bindingRows = Array.Empty<BindingRecord>();
    private IReadOnlyList<CertificateHygieneRow> _certRows = Array.Empty<CertificateHygieneRow>();
    private IReadOnlyList<SslMappingRow> _mappingRows = Array.Empty<SslMappingRow>();
    private IReadOnlyList<HttpSysSslMapping> _rawMappings = Array.Empty<HttpSysSslMapping>();
    private IReadOnlyList<CcsBindingResolution> _ccsRows = Array.Empty<CcsBindingResolution>();
    private IReadOnlyList<CcsCertificateFile> _ccsFileRows = Array.Empty<CcsCertificateFile>();
    private IReadOnlyList<RenewalRow> _renewalRows = Array.Empty<RenewalRow>();
    private RenewalHandoffInventory _handoffInventory = new(RenewalHandoffService.DefaultFolder, false, "", Array.Empty<RenewalHandoffFile>());
    private IReadOnlyList<BindingBackupRecord> _backupRows = Array.Empty<BindingBackupRecord>();
    private IReadOnlyList<CcsBackupRecord> _ccsSnapshotRows = Array.Empty<CcsBackupRecord>();
    private IReadOnlyList<CcsFileBackupRecord> _ccsFileBackupRows = Array.Empty<CcsFileBackupRecord>();
    private IReadOnlyList<FarmBindingRow> _farmRows = Array.Empty<FarmBindingRow>();
    private IReadOnlyList<HealthFinding> _detailedFindings = Array.Empty<HealthFinding>();
    private IReadOnlyList<string> _healthFindingList = Array.Empty<string>();
    private IReadOnlyList<string> _dataWarnings = Array.Empty<string>();
    private readonly Dictionary<string, HealthFinding> _protocolFindings = new(StringComparer.OrdinalIgnoreCase);
    private HttpSysSslDiscovery _httpSysLatest = new() { Error = "HTTP.sys mapping discovery has not run yet." };
    private bool _iisDiscoveryAvailable;
    private bool _certificateInventoryAvailable;
    private IisInstallationStatus _iisInstallationStatus = IisInstallationStatus.Unknown;
    private bool _iisPreflightWarningShown;
    private CcsState _ccsLatest = new() { Availability = CcsAvailability.Unconfirmed };
    private readonly Dictionary<string, (TlsProbeResult Result, string ExpectedThumbprint, DateTime ProbedAt)> _probeCache = new(StringComparer.OrdinalIgnoreCase);
    private readonly UiResumeState? _resumeState;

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

    public MainForm() : this(null) { }

    internal MainForm(UiResumeState? resumeState)
    {
        _resumeState = resumeState;
        var settingsLoad = _settingsService.Load();
        _settings = settingsLoad.Settings;
        _settingsLoadWarning = settingsLoad.Error;
        _backup = new BackupService(_settings.BackupFolder);
        _ccsFileService = new CcsFileService(_backup);

        Text = "MICRON IIS SSL Manager — V1.2";
        GridHelper.ApplyAppIcon(this);
        Width = 1400;
        Height = 820;
        StartPosition = FormStartPosition.CenterScreen;
        MinimumSize = new Size(1100, 650);
        FormClosing += (_, e) =>
        {
            if (!_siteMigrationBusy) return;
            e.Cancel = true;
            Refuse("Wait for the website migration to finish before closing MICRON IIS SSL Manager.", "Website migration in progress");
        };

        var top = GridHelper.CreateActionFlowBar(
            DockStyle.Top,
            FlowDirection.LeftToRight,
            ConfigureTopButton(_refresh, "Refresh IIS", (_, _) => RefreshData()),
            ConfigureTopButton(_import, "Import PFX", (_, _) => ImportPfx()),
            ConfigureTopButton(_assign, "Assign Certificate", (_, _) => AssignSelected()),
            ConfigureTopButton(_verify, "Verify TLS (SNI)", (_, _) => VerifyTlsAll()),
            ConfigureTopButton(_verifySelected, "Verify Selected", (_, _) => VerifySelectedBinding()),
            ConfigureTopButton(_healthFindings, "Findings (0)", (_, _) => ShowHealthFindings()),
            ConfigureTopButton(_exportReport, "Export Report…", (_, _) => ExportReport()),
            ConfigureTopButton(_settingsBtn, "Settings…", (_, _) => OpenSettings()));


        BuildBindingsTab();
        BuildCertificatesTab();
        BuildMappingsTab();
        BuildCcsTab();
        BuildRenewalsTab();
        BuildBackupsTab();
        BuildFarmTab();
        _homeTab.ToolTipText = "A plain-language summary of server health and common tasks.";
        _bindTab.ToolTipText = "IIS websites and the HTTPS endpoints configured for them.";
        _certTab.ToolTipText = "Certificates installed in the Windows computer certificate store.";
        _mapTab.ToolTipText = "The SSL certificates Windows HTTP.sys is actually configured to serve.";
        _ccsTab.ToolTipText = "Central Certificate Store settings, bindings, and certificate files.";
        _renewalTab.ToolTipText = "Certificates that need renewal and staged renewal files.";
        _backupTab.ToolTipText = "Saved changes and options to restore previous settings.";
        _farmTab.ToolTipText = "Compare certificate and binding health across servers.";
        _homeTab.Controls.Add(BuildHomeTab());
        _tabs.TabPages.AddRange([_homeTab, _bindTab, _certTab, _mapTab, _ccsTab, _renewalTab, _backupTab, _farmTab]);

        // Status bar + optional UAC relaunch
        _relaunchAdmin.Text = "Relaunch as Administrator";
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

        var menuStrip = BuildMainMenu();
        MainMenuStrip = menuStrip;

        Controls.Add(_tabs);
        Controls.Add(top);
        Controls.Add(menuStrip);
        Controls.Add(statusBar);

        AttachContextMenus();
        _status.TextChanged += (_, _) => _dashboardActivity.Text = _status.Text;
        UpdateActionButtons();

        _status.Text = IsAdministrator()
            ? "Administrator mode. Review every change before applying."
            : "Read-only mode: click 'Relaunch as Administrator' to make IIS or store changes.";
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
        fileMenu.DropDownItems.Add(MakeMenuItem("&Export Compliance Report…", Keys.Control | Keys.E, (_, _) => ExportReport()));
        fileMenu.DropDownItems.Add(new ToolStripSeparator());
        fileMenu.DropDownItems.Add(MakeMenuItem("&Settings…", Keys.None, (_, _) => OpenSettings()));
        var relaunchItem = MakeMenuItem("Relaunch as &Administrator", Keys.None, (_, _) => RelaunchAsAdministrator());
        relaunchItem.Visible = !IsAdministrator();
        fileMenu.DropDownItems.Add(relaunchItem);
        fileMenu.DropDownItems.Add(new ToolStripSeparator());
        fileMenu.DropDownItems.Add(MakeMenuItem("E&xit", Keys.Alt | Keys.F4, (_, _) => Close()));

        // View menu
        var viewMenu = new ToolStripMenuItem("&View");
        viewMenu.DropDownItems.Add(MakeMenuItem("&Overview", Keys.Control | Keys.D0, (_, _) => _tabs.SelectedTab = _homeTab));
        viewMenu.DropDownItems.Add(MakeMenuItem("&1. IIS Bindings", Keys.Control | Keys.D1, (_, _) => _tabs.SelectedTab = _bindTab));
        viewMenu.DropDownItems.Add(MakeMenuItem("&2. Certificates", Keys.Control | Keys.D2, (_, _) => _tabs.SelectedTab = _certTab));
        viewMenu.DropDownItems.Add(MakeMenuItem("&3. What Windows Serves", Keys.Control | Keys.D3, (_, _) => _tabs.SelectedTab = _mapTab));
        viewMenu.DropDownItems.Add(MakeMenuItem("&4. Central Store", Keys.Control | Keys.D4, (_, _) => _tabs.SelectedTab = _ccsTab));
        viewMenu.DropDownItems.Add(MakeMenuItem("&5. Renewals", Keys.Control | Keys.D5, (_, _) => _tabs.SelectedTab = _renewalTab));
        viewMenu.DropDownItems.Add(MakeMenuItem("&6. Backups & Restore", Keys.Control | Keys.D6, (_, _) => _tabs.SelectedTab = _backupTab));
        viewMenu.DropDownItems.Add(MakeMenuItem("&7. Multi-Server", Keys.Control | Keys.D7, (_, _) => _tabs.SelectedTab = _farmTab));
        viewMenu.DropDownItems.Add(new ToolStripSeparator());
        viewMenu.DropDownItems.Add(MakeMenuItem("Topology &Health Findings…", Keys.F8, (_, _) => ShowHealthFindings()));
        viewMenu.DropDownItems.Add(MakeMenuItem("Verify TLS (&SNI) — All Bindings", Keys.None, (_, _) => VerifyTlsAll()));
        viewMenu.DropDownItems.Add(MakeMenuItem("Verify &Selected Binding", Keys.None, (_, _) => VerifySelectedBinding()));
        viewMenu.DropDownItems.Add(MakeMenuItem("&Audit TLS Protocols & Ciphers (Selected)…", Keys.None, (_, _) => AuditSelectedBindingTls()));
        viewMenu.DropDownItems.Add(MakeMenuItem("Generate &CSR / Complete Certificate…", Keys.None, (_, _) => OpenCsrDialog()));

        // Help menu + About
        var helpMenu = new ToolStripMenuItem("&Help");
        helpMenu.DropDownItems.Add(MakeMenuItem("Run System Readiness Check…", Keys.None, (_, _) => RunReadinessCheck()));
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
        workflowsSub.DropDownItems.Add(MakeMenuItem("Web Farm && CLI Automation", Keys.None, (_, _) => ShowHelp(HelpTopicKey.FarmAndCli)));
        workflowsSub.DropDownItems.Add(new ToolStripSeparator());
        workflowsSub.DropDownItems.Add(MakeMenuItem("Live TLS (SNI), Findings && Reports", Keys.None, (_, _) => ShowHelp(HelpTopicKey.TlsAndFindings)));
        workflowsSub.DropDownItems.Add(MakeMenuItem("Settings, Security && Passwords", Keys.None, (_, _) => ShowHelp(HelpTopicKey.SecurityAndSettings)));
        helpMenu.DropDownItems.Add(workflowsSub);

        helpMenu.DropDownItems.Add(MakeMenuItem("&Troubleshooting && Known Limitations", Keys.None, (_, _) => ShowHelp(HelpTopicKey.Troubleshooting)));
        helpMenu.DropDownItems.Add(MakeMenuItem("&Keyboard Shortcuts && UI Tips", Keys.None, (_, _) => ShowHelp(HelpTopicKey.Shortcuts)));
        helpMenu.DropDownItems.Add(new ToolStripSeparator());
        helpMenu.DropDownItems.Add(MakeMenuItem("&About MICRON IIS SSL Manager…", Keys.None, (_, _) => ShowAbout()));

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
    }

    private void AttachContextMenus()
    {
        var bindMenu = new ContextMenuStrip();
        bindMenu.Items.Add("Verify TLS (selected binding)", null, (_, _) => VerifySelectedBinding());
        bindMenu.Items.Add("Audit TLS Protocols & Ciphers…", null, (_, _) => AuditSelectedBindingTls());
        bindMenu.Items.Add("Assign Certificate…", null, (_, _) => AssignSelected());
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
        _import.Enabled = canMutate;
        _assign.Enabled = canMutate;
        _verify.Enabled = !_probing;
        _verifySelected.Enabled = !_probing;
        _convertSslMode.Enabled = canMutate;
        _restartSite.Enabled = canMutate;
        _removeUnusedCert.Enabled = canMutate;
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
        _auditFarm.Enabled = !_farmBusy;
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
    private CcsCertificateFile? SelectedStoreFileQuiet() => _ccsFiles.CurrentRow?.DataBoundItem as CcsCertificateFile;

    private CcsCertificateFile? SelectedStoreFile()
    {
        if (SelectedStoreFileQuiet() is { } file) return file;
        Notify("Select a store file in the Store files grid first.", "Nothing selected");
        return null;
    }

    private bool RequireStoreFolder(CcsState state, string action)
    {
        if (state.StorePath.Length > 0 && state.StoreReadable) return true;
        Refuse($"The CCS store folder is not configured or cannot be read, so a store file cannot be {action}.", "CCS store unavailable");
        return false;
    }

    private static string CertificateLines(string subject, string thumbprint, string expiry) =>
        $"Certificate: {subject}{Environment.NewLine}Thumbprint: {thumbprint}{Environment.NewLine}Expires: {expiry}{Environment.NewLine}";

    private static string DescribeCcsFileChange(CcsFileChangePreview preview, string effect)
    {
        var fileLines = preview.NewName.Length > 0
            ? $"Current file: {preview.FileName}{Environment.NewLine}New name: {preview.NewName}{Environment.NewLine}"
            : $"File: {preview.FileName}{Environment.NewLine}";
        var certificate = preview.CertificateInspected ? CertificateLines(preview.Subject, preview.Thumbprint, preview.Expiry) : "";
        if (preview.CertificateNote.Length > 0) certificate += preview.CertificateNote + Environment.NewLine;
        return $"Store folder: {preview.StorePath}{Environment.NewLine}{fileLines}{certificate}{Environment.NewLine}{effect}{Environment.NewLine}{Environment.NewLine}Bindings are not modified. Continue?";
    }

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
                "This operation requires Administrator privileges. Relaunch MICRON IIS SSL Manager as Administrator now?",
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
                : "overview",
                siteName,
                bindingInformation);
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
        Func<Task<string[]>>? verify = null)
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
        _status.Text = "Checking IIS, HTTP.sys, CCS, backup, and ACME handoff readiness…";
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
            _status.Text = $"Readiness check complete: {report.Summary}";
        }
        catch (Exception ex)
        {
            if (!IsDisposed)
            {
                Refuse($"The setup check could not complete: {ex.Message}", "System readiness check failed");
                _status.Text = "System readiness check failed.";
            }
        }
        finally
        {
            _readinessBusy = false;
            if (!IsDisposed) UpdateActionButtons();
        }
    }
    private void ExportReport()
    {
        using var dlg = new SaveFileDialog
        {
            Title = "Export diagnostic & compliance report",
            Filter = "HTML Report (*.html)|*.html|CSV Bindings Report (*.csv)|*.csv|JSON Snapshot (*.json)|*.json",
            FileName = $"IIS-SSL-Report-{Environment.MachineName}-{DateTime.Now:yyyyMMdd-HHmm}"
        };

        if (dlg.ShowDialog(this) != DialogResult.OK) return;

        var snapshot = new ReportExportService.SnapshotInput(
            DateTime.Now,
            Environment.MachineName,
            _bindingRows,
            _mappingRows,
            _certRows,
            _ccsLatest,
            _ccsRows,
            _ccsFileRows,
            _renewalRows,
            _healthFindingList);

        try
        {
            var ext = Path.GetExtension(dlg.FileName).ToLowerInvariant();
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
    private void OpenSettings()
    {
        using var dlg = new SettingsDialog(_settings);
        if (dlg.ShowDialog(this) != DialogResult.OK) return;

        var replaceInvalidFile = _settingsLoadWarning.Length > 0;
        if (replaceInvalidFile &&
            !Confirm(
                "Preserve and replace unreadable settings?",
                $"{_settingsLoadWarning}{Environment.NewLine}{Environment.NewLine}" +
                "Saving will preserve a copy of the unreadable file before replacing it. If MICRON cannot preserve it, the save will be refused. Continue?"))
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
        _settingsLoadWarning = "";
        _backup = new BackupService(_settings.BackupFolder);
        _ccsFileService = new CcsFileService(_backup);
        _renewalRuns = new RenewalRunService(backupService: _backup);
        _backupLabel.Text = $"Backups folder: {_backup.BackupFolder}";
        _handoffCaption.Text = $"Handoff folder PFX files: {_settings.HandoffFolder}";
        _farmServersBox.Text = string.IsNullOrWhiteSpace(_settings.RemoteServers) ? Environment.MachineName : _settings.RemoteServers;
        RefreshData();
    }
}
