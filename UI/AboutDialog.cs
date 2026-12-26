using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using MicronIISSSLManager.Services;

namespace MicronIISSSLManager.UI;

/// <summary>
/// Comprehensive Windows About dialog displaying product version metadata, live environment
/// diagnostics, configured paths, capability matrix, release history, and operational notes.
/// </summary>
public sealed class AboutDialog : Form
{
    public AboutDialog(AppSettings settings, bool isAdministrator, Action? openHelp = null)
    {
        var norm = settings.Normalized();
        var asm = Assembly.GetExecutingAssembly();
        var version = AppInfo.Version;
        var description = asm.GetCustomAttribute<AssemblyDescriptionAttribute>()?.Description
            ?? "Standalone Windows Forms tool for IIS 10 HTTPS bindings, HTTP.sys SSL reconciliation, Central Certificate Store (CCS), handoff renewals, and targeted rollback.";

        Text = $"About {AppInfo.ProductName}";
        GridHelper.ApplyAppIcon(this);
        Width = 820;
        Height = 640;
        MinimumSize = new Size(660, 480);
        StartPosition = FormStartPosition.CenterParent;

        // Top product identity header
        var headerPanel = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 2,
            RowCount = 1,
            Padding = new Padding(16, 14, 16, 12),
            BackColor = Color.FromArgb(241, 245, 249)
        };
        headerPanel.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        headerPanel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

        var iconBox = new PictureBox
        {
            Size = new Size(48, 48),
            SizeMode = PictureBoxSizeMode.Zoom,
            Image = (GridHelper.GetAppIcon(new Size(48, 48)) ?? SystemIcons.Shield).ToBitmap(),
            Margin = new Padding(0, 2, 14, 2)
        };

        var titleStack = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1,
            RowCount = 3
        };
        titleStack.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        titleStack.Controls.Add(new Label
        {
            Text = $"{AppInfo.ProductName} — Version {version}",
            Font = new Font("Segoe UI", 13f, FontStyle.Bold),
            ForeColor = Color.FromArgb(15, 23, 42),
            AutoSize = true,
            Margin = new Padding(0, 0, 0, 2)
        }, 0, 0);
        titleStack.Controls.Add(new Label
        {
            Text = description,
            Font = new Font("Segoe UI", 9.5f),
            ForeColor = Color.FromArgb(51, 65, 85),
            AutoSize = true,
            Dock = DockStyle.Fill,
            Margin = new Padding(0, 0, 0, 4)
        }, 0, 1);
        titleStack.Controls.Add(new Label
        {
            Text = $"Edition: .NET 10 Windows Desktop ({RuntimeInformation.ProcessArchitecture})  |  Privilege mode: {(isAdministrator ? "Administrator (Full Control)" : "Standard User (Read-Only)")}",
            Font = new Font("Segoe UI", 9f, FontStyle.Bold),
            ForeColor = isAdministrator ? Color.FromArgb(21, 128, 61) : Color.FromArgb(180, 83, 9),
            AutoSize = true,
            Margin = Padding.Empty
        }, 0, 2);

        headerPanel.Controls.Add(iconBox, 0, 0);
        headerPanel.Controls.Add(titleStack, 1, 0);

        // Comprehensive structured tabs inside About
        var tabs = new TabControl { Dock = DockStyle.Fill, Padding = new Point(10, 5) };

        var envTab = new TabPage("System & Paths") { Padding = new Padding(8) };
        var capabilitiesTab = new TabPage("Capabilities & Architecture") { Padding = new Padding(8) };
        var notesTab = new TabPage("Security & Operational Notes") { Padding = new Padding(8) };

        var envText = BuildEnvironmentSummary(version, norm, isAdministrator);
        var capText = BuildCapabilitiesSummary();
        var notesText = BuildOperationalNotes();

        envTab.Controls.Add(CreateReadOnlyBox(envText));
        capabilitiesTab.Controls.Add(CreateReadOnlyBox(capText));
        notesTab.Controls.Add(CreateReadOnlyBox(notesText));

        tabs.TabPages.AddRange([envTab, capabilitiesTab, notesTab]);

        var close = new Button { Text = "Close", DialogResult = DialogResult.Cancel };
        var copyInfo = new Button { Text = "Copy system & app info" };
        copyInfo.Click += (_, _) =>
        {
            Clipboard.SetText(envText + Environment.NewLine + Environment.NewLine + capText + Environment.NewLine + Environment.NewLine + notesText);
            copyInfo.Text = "Copied";
        };
        var openHelpBtn = new Button { Text = "Open Help Center (F1)" };
        openHelpBtn.Visible = openHelp is not null;
        openHelpBtn.Click += (_, _) =>
        {
            Close();
            openHelp?.Invoke();
        };

        var caption = new Label
        {
            Text = "Verify changes on staging IIS 10 servers before production rollout.",
            ForeColor = Color.FromArgb(71, 85, 105)
        };
        var bottom = GridHelper.CreateCaptionActionBar(caption, DockStyle.Bottom, shaded: true, openHelpBtn, copyInfo, close);

        Controls.Add(tabs);
        Controls.Add(headerPanel);
        Controls.Add(bottom);
        CancelButton = close;
    }

    private static RichTextBox CreateReadOnlyBox(string content) => new()
    {
        Dock = DockStyle.Fill,
        ReadOnly = true,
        BorderStyle = BorderStyle.FixedSingle,
        BackColor = Color.White,
        ForeColor = Color.FromArgb(30, 41, 59),
        Font = new Font("Consolas", 9.5f),
        Text = content,
        WordWrap = true,
        ScrollBars = RichTextBoxScrollBars.Vertical
    };

    private static string BuildEnvironmentSummary(string version, AppSettings s, bool isAdmin)
    {
        var sb = new StringBuilder();
        sb.AppendLine("APPLICATION & RUNTIME DETAILS");
        sb.AppendLine($"  Application:         {AppInfo.ProductName}");
        sb.AppendLine($"  Version:             {version}");
        sb.AppendLine($"  Runtime:             {RuntimeInformation.FrameworkDescription}");
        sb.AppendLine($"  OS / Architecture:   {Environment.OSVersion} ({RuntimeInformation.OSArchitecture})");
        sb.AppendLine($"  Process Arch:        {RuntimeInformation.ProcessArchitecture}");
        sb.AppendLine($"  Machine Name:        {Environment.MachineName}");
        sb.AppendLine($"  User Context:        {Environment.UserDomainName}\\{Environment.UserName}");
        sb.AppendLine($"  Elevated (Admin):    {(isAdmin ? "Yes" : "No (Read-Only UI)")}");
        sb.AppendLine($"  Executable Path:     {Environment.ProcessPath ?? AppContext.BaseDirectory}");
        sb.AppendLine();
        sb.AppendLine("ACTIVE CONFIGURATION & WORKING FOLDERS");
        sb.AppendLine($"  Settings JSON:       {AppSettingsService.DefaultSettingsPath}");
        sb.AppendLine($"  Renewal Handoff Dir: {s.HandoffFolder}");
        sb.AppendLine($"  Backup Root Dir:     {s.BackupFolder}");
        sb.AppendLine($"  Renewal Window:      {s.RenewalWindowDays} day(s)");
        sb.AppendLine($"  Backup Retention:    {(s.BackupRetentionDays == 0 ? "Unlimited (0)" : s.BackupRetentionDays + " day(s)")}");
        sb.AppendLine($"  Min Backups / Target:{s.BackupKeepMinPerTarget}");
        return sb.ToString();
    }

    private static string BuildCapabilitiesSummary()
    {
        var sb = new StringBuilder();
        sb.AppendLine("CORE MODULES & RELEASE CAPABILITIES");
        sb.AppendLine();
        sb.AppendLine("[V1.0 Baseline]");
        sb.AppendLine("  • Async IIS HTTPS binding discovery off the UI thread.");
        sb.AppendLine("  • Full integer SslFlags visibility with SNI / CCS bit interpretation.");
        sb.AppendLine("  • LocalMachine\\My inventory, PFX import (non-exportable machine key),");
        sb.AppendLine("    and controlled per-binding certificate assignment with SAN/date/key checks.");
        sb.AppendLine();
        sb.AppendLine("[V1.1 Core]");
        sb.AppendLine("  • HTTP.sys SSL mapping discovery via 'netsh http show sslcert' (JSON preferred,");
        sb.AppendLine("    localized text-block fallback) + SslCcsBindingInfo registry confirmation.");
        sb.AppendLine("  • Side-by-side IIS vs. HTTP.sys reconciliation (Matched, Mismatch, Missing, Orphan).");
        sb.AppendLine("  • Live local SNI/TLS probe reporting served certificate, protocol, and chain status.");
        sb.AppendLine("  • Version-2 single-binding JSON backups + targeted IIS/HTTP.sys rollback.");
        sb.AppendLine();
        sb.AppendLine("[V1.2 Full Release]");
        sb.AppendLine("  • Full IPv4 & IPv6 ([::], [addr]:port:host) binding parsing and HTTP.sys keying.");
        sb.AppendLine("  • Scoped CCS + SNI (hostname:port) HTTP.sys reconciliation.");
        sb.AppendLine("  • Complete Central Certificate Store workflow: Get/Enable/Configure/Disable/Clear");
        sb.AppendLine("    (native Registry + DPAPI, zero PowerShell), snapshot restore, store path tester,");
        sb.AppendLine("    non-overwriting store file import, backed-up renewal rotation, SAN-aware rename, orphan removal.");
        sb.AppendLine("  • Handoff renewal engine: dry-run planning, single & batch commits for CCS and");
        sb.AppendLine("    LocalMachine bindings, SecureString PFX password unlock, site restart & TLS re-probe.");
        sb.AppendLine("  • LocalMachine certificate hygiene (In use / Superseded / Unused / Expired) +");
        sb.AppendLine("    safe archival .cer removal, SSL mode conversion, HTTP.sys sync & orphan delete.");
        sb.AppendLine("  • Multi-tab search filters, column sorting, cross-tab jumps, interactive Findings");
        sb.AppendLine("    with quick-fix actions, and static + live domain/subdomain mismatch checks.");
        sb.AppendLine("  • External ACME client launcher (win-acme / Certify), CSR generator &");
        sb.AppendLine("    .cer/.p7b completion, on-demand online CRL/OCSP check, TLS 1.0–1.3 cipher audit,");
        sb.AppendLine("    system readiness report, IIS Express/dev port filter, Web-Farm remote C# view,");
        sb.AppendLine("    and headless --audit CLI mode.");
        sb.AppendLine("  • HTML/CSV/JSON compliance export, backup health & retention pruning.");
        sb.AppendLine();
        sb.AppendLine("[V1.3 Release]");
        sb.AppendLine("  • HTTPS coverage audit of every website: plain HTTP endpoints, live endpoint check,");
        sb.AppendLine("    and aggregated Findings.");
        sb.AppendLine("  • Change journal with a hash chain, a read-only viewer, CSV/JSON export, and");
        sb.AppendLine("    handling for entries written before the chain existed.");
        sb.AppendLine("  • CLI webhook notification, crash log, per-monitor DPI, and a Help topic for");
        sb.AppendLine("    every page.");
        sb.AppendLine();
        sb.AppendLine("[V0.1.0 Release]");
        sb.AppendLine("  • Pure C# architecture (zero PowerShell / winrs): native Win32 httpapi.dll SSL");
        sb.AppendLine("    binding engine, native Windows CCS registry + DPAPI, CryptoAPI SAN self-signed");
        sb.AppendLine("    certificates, Windows Update + .msu IIS patch scanner/installer with CVE/CVSS.");
        sb.AppendLine("  • Built-in RFC 8555 ACME v2 (Let's Encrypt HTTP-01 & DNS-01 webhooks/Cloudflare).");
        sb.AppendLine("  • Executive PDF compliance & fix reports (0–100 Health Score, custom branding),");
        sb.AppendLine("    Auto-Pilot batch fix wizard, 60s Canary auto-rollback, CAPI/CNG private-key ACL repair,");
        sb.AppendLine("    per-site AppPool checks, DNS CAA / OCSP stapling audit, HTTP/2 & HTTP/3 inspection.");
        sb.AppendLine("  • Whole-site snapshot export & SHA-256 clone restore, per-node direct farm TLS probing,");
        sb.AppendLine("    Visual Expiry Roadmap, anonymized support bundles, in-app log viewer, and high-contrast mode.");
        return sb.ToString();
    }

    private static string BuildOperationalNotes()
    {
        var sb = new StringBuilder();
        sb.AppendLine("SECURITY, ROLLBACK & OPERATIONAL GUARANTEES");
        sb.AppendLine();
        sb.AppendLine("1. Zero Plaintext Password Persistence");
        sb.AppendLine("   PFX and CCS share/private-key passwords travel strictly in SecureString instances");
        sb.AppendLine("   and are never written to logs, JSON backups, CCS snapshots, or exported reports.");
        sb.AppendLine();
        sb.AppendLine("2. Targeted Rollback (Never Overwrites applicationHost.config)");
        sb.AppendLine("   applicationHost.config copies are stored solely as reference artifacts. Binding");
        sb.AppendLine("   rollback restores only the recorded binding hash/store and HTTP.sys mapping so");
        sb.AppendLine("   unrelated IIS site changes made later remain intact.");
        sb.AppendLine();
        sb.AppendLine("3. CCS Protection & Naming Discipline");
        sb.AppendLine("   CCS-flagged bindings are deliberately blocked from standard binding hash assignment.");
        sb.AppendLine("   Manual imports never overwrite. Renewal rotations, renames, and removals are recoverable from backups.");
        sb.AppendLine();
        sb.AppendLine("4. Offline Chain & Revocation Scope");
        sb.AppendLine("   Certificate inventory and live TLS probes build X509Chain trust offline for speed");
        sb.AppendLine("   and air-gap safety; online CRL/OCSP revocation is NOT evaluated.");
        sb.AppendLine();
        sb.AppendLine("5. Wildcard Matching Rule");
        sb.AppendLine("   SAN/CN validation follows standard single leftmost DNS wildcard semantics");
        sb.AppendLine("   (e.g., '*.example.com' covers 'app.example.com', not 'example.com' or sub-levels).");
        sb.AppendLine();
        sb.AppendLine("6. Scope Boundary & Scheduling");
        sb.AppendLine("   Built-in ACME v2 issuance uses HTTP-01 site-root verification when requested interactively,");
        sb.AppendLine("   and Automatic Daily Audits run via Windows Task Scheduler calling headless '--audit'.");
        return sb.ToString();
    }
}
