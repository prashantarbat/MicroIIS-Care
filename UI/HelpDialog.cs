using MicronIISSSLManager.Services;

namespace MicronIISSSLManager.UI;

public enum HelpTopicKey
{
    Overview = 0,
    Elevation = 1,
    Bindings = 2,
    Certificates = 3,
    HttpSys = 4,
    Ccs = 5,
    Renewal = 6,
    Backups = 7,
    TlsAndFindings = 8,
    SecurityAndSettings = 9,
    Troubleshooting = 10,
    Shortcuts = 11,
    FarmAndCli = 12,
    HttpCoverage = 13,
    Journal = 14,
    TlsHardening = 15,
    Baseline = 16,
    CisChecklist = 17,
    AcmeAndNative = 18,
    ReachabilityAndSecurityPack = 19
}

/// <summary>
/// Classic searchable Windows Help Center dialog presenting comprehensive documentation for
/// every tab, workflow, setting, security rule, and troubleshooting scenario in the current release.
/// </summary>
public sealed class HelpDialog : Form
{
    private sealed record HelpSection(string Heading, string Body);
    private sealed record HelpTopic(HelpTopicKey Key, string Title, string Summary, IReadOnlyList<HelpSection> Sections)
    {
        public override string ToString() => Title;
    }

    private readonly List<HelpTopic> _allTopics;
    private readonly ListBox _topicList = new();
    private readonly RichTextBox _viewer = new();
    private readonly Label _topicTitle = new();
    private readonly Label _topicSummary = new();
    private readonly TextBox _searchBox;
    private List<HelpTopic> _filteredTopics = new();

    public HelpDialog(AppSettings settings, HelpTopicKey initialTopic = HelpTopicKey.Overview)
    {
        _allTopics = BuildTopics(settings.Normalized());

        Text = $"MICRO-ISS-Manager — Help & Documentation (V{AppInfo.Version})";
        GridHelper.ApplyAppIcon(this);
        Width = 1080;
        Height = 720;
        MinimumSize = new Size(780, 520);
        StartPosition = FormStartPosition.CenterParent;

        var filterBar = GridHelper.CreateFilterBar("Search help topics and content (e.g. SNI, CCS, PFX, netsh, IPv6, rollback)…", out _searchBox);
        _searchBox.TextChanged += (_, _) => ApplyTopicFilter();

        var split = new SplitContainer
        {
            Dock = DockStyle.Fill,
            FixedPanel = FixedPanel.Panel1,
            SplitterWidth = 6,
            Size = new Size(1060, 560),
            BackColor = Color.FromArgb(226, 232, 240)
        };
        split.Panel1MinSize = 220;
        split.Panel2MinSize = 420;
        split.SplitterDistance = 280;

        _topicList.Dock = DockStyle.Fill;
        _topicList.BorderStyle = BorderStyle.None;
        _topicList.IntegralHeight = false;
        _topicList.Font = new Font("Segoe UI", 9.5f);
        _topicList.BackColor = Color.FromArgb(248, 250, 252);
        _topicList.ForeColor = Color.FromArgb(15, 23, 42);
        _topicList.ItemHeight = 28;
        _topicList.DrawMode = DrawMode.OwnerDrawFixed;
        _topicList.DrawItem += DrawTopicItem;
        _topicList.SelectedIndexChanged += (_, _) => RenderSelectedTopic();

        var leftHeader = GridHelper.CreateBanner(new Label
        {
            Text = "Contents",
            Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
            ForeColor = Color.FromArgb(15, 23, 42)
        }, shaded: true);

        split.Panel1.Controls.Add(_topicList);
        split.Panel1.Controls.Add(leftHeader);

        _topicTitle.Font = new Font("Segoe UI", 12f, FontStyle.Bold);
        _topicTitle.ForeColor = Color.FromArgb(15, 23, 42);
        _topicTitle.UseMnemonic = false;
        _topicTitle.AutoSize = true;
        _topicTitle.Dock = DockStyle.Top;
        _topicTitle.Padding = new Padding(12, 10, 12, 2);

        _topicSummary.Font = new Font("Segoe UI", 9f);
        _topicSummary.ForeColor = Color.FromArgb(71, 85, 105);
        _topicSummary.UseMnemonic = false;
        _topicSummary.AutoSize = true;
        _topicSummary.Dock = DockStyle.Top;
        _topicSummary.Padding = new Padding(12, 0, 12, 8);

        var headerBox = new Panel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            BackColor = Color.FromArgb(248, 250, 252)
        };
        headerBox.Controls.Add(_topicSummary);
        headerBox.Controls.Add(_topicTitle);

        _viewer.Dock = DockStyle.Fill;
        _viewer.ReadOnly = true;
        _viewer.BorderStyle = BorderStyle.None;
        _viewer.BackColor = Color.White;
        _viewer.ForeColor = Color.FromArgb(30, 41, 59);
        _viewer.Font = new Font("Segoe UI", 10f);
        _viewer.Padding = new Padding(12);
        _viewer.DetectUrls = false;
        _viewer.WordWrap = true;
        _viewer.ScrollBars = RichTextBoxScrollBars.Vertical;

        split.Panel2.Controls.Add(_viewer);
        split.Panel2.Controls.Add(headerBox);

        var close = new Button { Text = "Close", DialogResult = DialogResult.Cancel };
        var copy = new Button { Text = "Copy topic" };
        copy.Click += (_, _) =>
        {
            if (_topicList.SelectedItem is HelpTopic topic)
            {
                Clipboard.SetText(FormatPlainText(topic));
                copy.Text = "Copied";
            }
        };
        var expandNote = new Label
        {
            Text = "Press F1 anywhere in the main window to open this Help Center.",
            ForeColor = Color.FromArgb(71, 85, 105)
        };
        var bottom = GridHelper.CreateCaptionActionBar(expandNote, DockStyle.Bottom, shaded: true, copy, close);

        Controls.Add(split);
        Controls.Add(filterBar);
        Controls.Add(bottom);
        CancelButton = close;

        ApplyTopicFilter(initialTopic);
    }

    public void SelectTopic(HelpTopicKey key)
    {
        var idx = _filteredTopics.FindIndex(t => t.Key == key);
        if (idx < 0 && _searchBox.Text.Length > 0)
        {
            _searchBox.Text = "";
            idx = _filteredTopics.FindIndex(t => t.Key == key);
        }
        if (idx >= 0)
            _topicList.SelectedIndex = idx;
    }

    private void ApplyTopicFilter(HelpTopicKey? preferredKey = null)
    {
        var selectedKey = preferredKey ?? (_topicList.SelectedItem as HelpTopic)?.Key ?? HelpTopicKey.Overview;
        var query = _searchBox.Text;

        _filteredTopics = _allTopics.Where(t =>
            GridHelper.MatchesAny(query, t.Title, t.Summary, string.Join(" ", t.Sections.Select(s => s.Heading + " " + s.Body)))).ToList();

        _topicList.BeginUpdate();
        _topicList.Items.Clear();
        foreach (var t in _filteredTopics)
            _topicList.Items.Add(t);
        _topicList.EndUpdate();

        var matchIdx = _filteredTopics.FindIndex(t => t.Key == selectedKey);
        if (matchIdx >= 0)
            _topicList.SelectedIndex = matchIdx;
        else if (_filteredTopics.Count > 0)
            _topicList.SelectedIndex = 0;
        else
            RenderEmpty();
    }

    private void DrawTopicItem(object? sender, DrawItemEventArgs e)
    {
        if (e.Index < 0 || e.Index >= _topicList.Items.Count) return;
        var item = (HelpTopic)_topicList.Items[e.Index];
        var selected = (e.State & DrawItemState.Selected) == DrawItemState.Selected;

        using var backBrush = new SolidBrush(selected ? Color.FromArgb(219, 234, 254) : Color.FromArgb(248, 250, 252));
        e.Graphics.FillRectangle(backBrush, e.Bounds);

        if (selected)
        {
            using var accent = new SolidBrush(Color.FromArgb(37, 99, 235));
            e.Graphics.FillRectangle(accent, e.Bounds.X, e.Bounds.Y + 3, 4, e.Bounds.Height - 6);
        }

        var textBounds = new Rectangle(e.Bounds.X + 12, e.Bounds.Y, e.Bounds.Width - 16, e.Bounds.Height);
        var font = selected ? new Font(_topicList.Font, FontStyle.Bold) : _topicList.Font;
        try
        {
            TextRenderer.DrawText(
                e.Graphics,
                item.Title,
                font,
                textBounds,
                Color.FromArgb(15, 23, 42),
                TextFormatFlags.Left | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix);
        }
        finally
        {
            if (selected) font.Dispose();
        }
    }

    private void RenderSelectedTopic()
    {
        if (_topicList.SelectedItem is not HelpTopic topic)
        {
            RenderEmpty();
            return;
        }

        _topicTitle.Text = topic.Title;
        _topicSummary.Text = topic.Summary;

        _viewer.Clear();
        _viewer.SelectionIndent = 12;
        _viewer.SelectionRightIndent = 12;

        using var headingFont = new Font("Segoe UI", 10.5f, FontStyle.Bold);
        using var bodyFont = new Font("Segoe UI", 9.75f, FontStyle.Regular);
        var headingColor = Color.FromArgb(15, 23, 42);
        var bodyColor = Color.FromArgb(30, 41, 59);

        for (var i = 0; i < topic.Sections.Count; i++)
        {
            var sec = topic.Sections[i];
            if (i > 0)
            {
                _viewer.SelectionFont = bodyFont;
                _viewer.AppendText(Environment.NewLine);
            }

            _viewer.SelectionFont = headingFont;
            _viewer.SelectionColor = headingColor;
            _viewer.AppendText(sec.Heading + Environment.NewLine);

            _viewer.SelectionFont = bodyFont;
            _viewer.SelectionColor = bodyColor;
            _viewer.AppendText(sec.Body.TrimEnd() + Environment.NewLine);
        }

        _viewer.SelectionStart = 0;
        _viewer.ScrollToCaret();
    }

    private void RenderEmpty()
    {
        _topicTitle.Text = "No matching help topics";
        _topicSummary.Text = "Clear the search filter to browse all documentation sections.";
        _viewer.Text = "No help topic matched your search query.";
    }

    private static string FormatPlainText(HelpTopic topic)
    {
        var lines = new List<string> { topic.Title, topic.Summary, new string('=', 60), "" };
        foreach (var sec in topic.Sections)
        {
            lines.Add(sec.Heading);
            lines.Add(sec.Body.TrimEnd());
            lines.Add("");
        }
        return string.Join(Environment.NewLine, lines);
    }

    private static List<HelpTopic> BuildTopics(AppSettings s) =>
    [
        new(
            HelpTopicKey.Overview,
            "1. Overview & Quick Start",
            $"Architecture, design goals, and daily workflow for MICRO-ISS-Manager V{AppInfo.Version}.",
            [
                new("Purpose",
                    "MICRO-ISS-Manager is a standalone Windows administration tool for local IIS 10 HTTPS infrastructure. Unlike the basic IIS Manager bindings screen, it correlates three layers side by side:\n" +
                    "• IIS configuration (applicationHost.config via Microsoft.Web.Administration)\n" +
                    "• HTTP.sys kernel SSL registration (netsh http show sslcert and SslCcsBindingInfo registry hints)\n" +
                    "• Real-world TLS delivery (live SNI loopback/local IP TLS probe) and Central Certificate Store (CCS) store files."),
                new("Typical Quick-Start Workflow",
                    "1. MICRON checks whether IIS is installed before scanning. If it is not detected, install the IIS Web Server role and management components, then select Refresh IIS.\n" +
                    "2. Start on Overview and wait for the first server check to finish.\n" +
                    "3. Review the health summary and open Findings to see critical issues first and their recommended next steps.\n" +
                    "4. Use Check server setup if IIS, permissions, backups, or renewal handoff are not ready.\n" +
                    "5. Review Renewals or use Verify TLS now to check what clients receive.\n" +
                    "6. Before changing IIS, HTTP.sys, certificates, or the Central Store, review the plan and confirmation. MICRON creates backups where applicable.\n" +
                    "7. Administrator access is requested when an action needs it. After accepting the prompt, MICRON restores the active tab and selected binding when possible.\n" +
                    "8. Use Export Report… to save an HTML, CSV, or JSON audit snapshot."),
                new("Important Scope Note",
                    "This tool manages local certificates, IIS bindings, HTTP.sys mappings, CCS settings/files, pre-staged handoff renewals, and website content relocation. It does NOT connect to the public internet, request ACME/Let's Encrypt certificates, or modify applicationHost.config via blind full-file restores.")
            ]),

        new(
            HelpTopicKey.Elevation,
            "2. Privilege Levels & UAC Elevation",
            "What works in Read-Only mode vs. what requires Administrator privileges.",
            [
                new("Standard User (Read-Only Mode)",
                    "When launched un-elevated:\n" +
                    "• LocalMachine\\My certificate inspection and expiry posture work when readable.\n" +
                    "• Live TLS (SNI) probes and Help / Settings viewing work.\n" +
                    "• Reading applicationHost.config or netsh http show sslcert may fail with Access Denied on hardened IIS servers; when IIS discovery is denied, the status bar reports 'IIS discovery failed.' cleanly instead of pretending 0 bindings exist."),
                new("Administrator Mode (Full Control)",
                    "Click 'Relaunch as Administrator' in the bottom status bar (or File -> Relaunch as Administrator) to re-launch with a UAC elevation prompt.\n\n" +
                    "Administrator rights are required for:\n" +
                    "• Reading protected applicationHost.config sections cleanly\n" +
                    "• Importing PFX files into LocalMachine\\My\n" +
                    "• Assigning certificates, converting SSL mode (SNI / CCS), or restarting IIS sites\n" +
                    "• Syncing HTTP.sys mappings or removing orphan HTTP.sys mappings\n" +
                    "• Enabling, configuring, disabling, clearing, or restoring CCS settings & store files\n" +
                    "• Removing unused LocalMachine certificates, running single/batch handoff renewals or binding rollbacks, and relocating website content.")
            ]),

        new(
            HelpTopicKey.Bindings,
            "3. HTTPS Bindings Tab",
            "IIS binding discovery, IPv6 parsing, SslFlags interpretation, smart certificate assignment, and mode conversion.",
            [
                new("Columns Explained",
                    "• Site / Site ID: IIS website name and numeric identifier.\n" +
                    "• Binding: Full IIS BindingInformation string (supports IPv4, wildcard *, and bracketed IPv6 like [::]:443:host or [2001:db8::1]:443:).\n" +
                    "• IP / Port / Host name: Parsed right-to-left so IPv6 colons never break host or port extraction.\n" +
                    "• SSL flags / SSL mode: Exact raw integer SslFlags bitmask alongside human interpretation (Legacy IP:Port, SNI, CCS, or CCS + SNI).\n" +
                    "• Thumbprint / Store / Subject / Expires / Cert status: Resolved certificate metadata from LocalMachine.\n" +
                    "• TLS verify: Last live handshake result, served protocol (e.g. Tls13), issuer, and probe timestamp. Marked '[stale]' if IIS thumbprint changed after the probe."),
                new("Adding & Removing One Binding",
                    "Use 'Add binding…' to add one HTTP or HTTPS binding: choose the website, the protocol, the IP address, the port, and an optional host name. 'Remove binding…' removes the binding of the selected row.\n" +
                    "Both actions copy applicationHost.config to the backup folder and read the copy back first. IIS is read again after the change to confirm the binding is present or gone. Every attempt is written to the change journal. A new HTTPS binding has no certificate until you assign one."),
                new("Smart Certificate Assignment",
                    "Select any non-CCS binding and click 'Assign Certificate' (top bar) to open SmartCertificatePicker:\n" +
                    "• Automatically ranks certificates by compatibility (valid dates, accessible private key, and matching SAN/CN for the binding's host name).\n" +
                    "• Toggle 'Show only compatible certificates' to filter out expired/mismatched entries, or use 'Import PFX…' inline.\n" +
                    "• Warns explicitly when changing a non-SNI binding that shares an IP:Port endpoint with other non-SNI sites.\n" +
                    "• Write a v2 per-binding JSON backup + reference copy of applicationHost.config before applying changes.\n" +
                    "• CCS bindings are intentionally blocked from traditional assignment because CCS resolves certificates by host-name.pfx filename rather than IIS binding hash."),
                new("Protocol & Cipher Compliance Audit + Mode Conversion",
                    "• Audit TLS / Ciphers…: Tests TLS 1.0, TLS 1.1, TLS 1.2, and TLS 1.3 handshakes individually against the binding, reports negotiated IANA cipher suites, flags deprecated TLS 1.0/1.1 acceptance or weak ciphers (RC4/3DES/DES/NULL/MD5), and surfaces non-compliant findings into Findings (N).\n" +
                    "• Convert SSL mode…: Safely toggles SNI (bit 1) or CCS (bit 2) flags on an existing binding after confirmation.\n" +
                    "• Restart IIS site…: Stops and starts the selected IIS website (useful if HTTP.sys/IIS holds onto a cached certificate handle after a swap)."),
                new("Relocating Website Content",
                    "Right-click an HTTPS binding and choose 'Move website content…'. Select an empty destination folder on a drive with enough free space. MICRON copies every IIS application and virtual directory, preserving NTFS DACLs with Robocopy; the site remains online for the initial copy and is stopped while the final sync and physical-path switch run.\n" +
                    "The original folders remain in place after a successful switch. MICRON asks separately before removing them and refuses cleanup if another IIS site references an overlapping source path. Junctions and symbolic links must be handled manually before migration. Validate the site and its application-specific writable folders at the new location before removing the originals.\n" +
                    "This does not relocate IIS access logs, application log/temp folders outside the configured physical paths, or Windows/IIS system temp directories; configure those separately."),
                new("Context Menu & Cross-Tab Jumps",
                    "Right-click any binding row to Verify TLS, Audit TLS Protocols & Ciphers, Assign Certificate, Generate CSR for Host, Inspect Certificate Details, Convert SSL Mode, Restart Site, Move website content, Copy Thumbprint/Host Name, or jump directly to the matching row in HTTP.sys Mappings, CCS Resolution, or Renewal Posture.")
            ]),

        new(
            HelpTopicKey.Certificates,
            "4. LocalMachine Certificates Tab",
            "Inventory, hygiene analysis, CSR generation/completion, online revocation, and safe archival removal.",
            [
                new("Hygiene Classification",
                    "Every certificate in LocalMachine\\My is cross-referenced against discovered IIS bindings AND HTTP.sys SSL mappings:\n" +
                    "• In use (Green): Actively referenced by one or more IIS bindings or HTTP.sys mappings.\n" +
                    "• Superseded (Amber): Same primary DNS name is already covered by a newer valid in-use certificate.\n" +
                    "• Unused (Amber): Valid dates, not referenced by any binding or HTTP.sys mapping.\n" +
                    "• EXPIRED (unused) (Red): Past NotAfter date and not currently referenced anywhere."),
                new("Certificate Inspector & On-Demand CRL/OCSP Check",
                    "Double-click any row or click 'Certificate details…' to view Subject, Issuer, Serial, Key Algorithm/Size, Key Usage, Server Authentication EKU, full DNS SAN list, offline chain status, and warnings.\n" +
                    "Click 'Check Online Revocation (CRL/OCSP)' inside the Details dialog whenever you want an on-demand online CRL/OCSP verification with a 10-second timeout."),
                new("CSR Generator & Pending Certificate Completion",
                    "Click 'Generate CSR / Complete…' (or right-click a binding -> Generate CSR for Host…) to:\n" +
                    "• Generate RSA (2048/3072/4096) or ECDSA (P-256/P-384) PEM CSRs backed by a non-exportable LocalMachine CNG key container.\n" +
                    "• Complete CA-issued .cer / .crt / .pem / .p7b files directly into LocalMachine\\My (verifying public key SPKI match first and installing .p7b intermediate CA certificates into LocalMachine\\CA)."),
                new("Safely Removing Unused Certificates",
                    "• Use the 'Unused / expired only' checkbox to quickly review cleanup candidates.\n" +
                    "• 'Remove unused cert…' requires Administrator, re-checks that the certificate is NOT referenced by IIS or HTTP.sys, exports a public .cer backup + metadata JSON into the backup folder first, and then removes it from LocalMachine\\My.")
            ]),

        new(
            HelpTopicKey.HttpSys,
            "5. HTTP.sys SSL Mappings Tab",
            "Reconciling netsh http show sslcert kernel state against IIS configuration.",
            [
                new("How Discovery Works",
                    "Runs 'netsh http show sslcert' (preferring json=enable where supported, with localized block-structure fallback) and reads HKLM\\SYSTEM\\CurrentControlSet\\Services\\HTTP\\Parameters\\SslCcsBindingInfo for CCS port registrations."),
                new("Reconciliation States",
                    "• Matched (Green): IIS binding and HTTP.sys mapping agree on endpoint key and thumbprint/store.\n" +
                    "• CCS Scoped (Green): For CCS + SNI bindings, matches either scoped hostname:port or bare ccs:<port> HTTP.sys registrations.\n" +
                    "• MISMATCH (Red): IIS binding expects one certificate thumbprint/store, while HTTP.sys serves a different one.\n" +
                    "• No HTTP.sys mapping (Red): IIS has an HTTPS binding configured, but kernel HTTP.sys has no matching sslcert entry.\n" +
                    "• Orphan HTTP.sys mapping (Amber): HTTP.sys has an entry that no IIS binding uses."),
                new("Dev Port Noise Filter & Repair Actions",
                    "• Hide IIS Express / dev (44300–44399): Check this box above the grid to hide Visual Studio / IIS Express development bindings (ports 44300–44399) when no full IIS binding uses them.\n" +
                    "• Issues only: Check this box to focus strictly on MISMATCH, missing mapping, and orphan entries.\n" +
                    "• Sync HTTP.sys to IIS…: Updates HTTP.sys on the selected mismatched or missing endpoint to match IIS (requires Administrator).\n" +
                    "• Remove orphan mapping…: Deletes the unreferenced HTTP.sys sslcert registration via netsh after confirmation (requires Administrator).\n" +
                    "Click the top discovery status banner at any time to read full parse diagnostics and warnings.")
            ]),

        new(
            HelpTopicKey.Ccs,
            "6. Central Certificate Store (CCS) Tab",
            "Managing IIS CCS configuration, store reachability, bindings resolution, and store files.",
            [
                new("Configuration & State Confirmation",
                    "Confirmed natively without PowerShell using IIS feature registration and the 64-bit HKLM\\SOFTWARE\\Microsoft\\IIS\\CentralCertProvider registry configuration (passwords protected with machine-scope DPAPI). Use the bottom bar to:\n" +
                    "• Re-read CCS state\n" +
                    "• Configure / enable CCS…: Set UNC/local store folder, test folder reachability & PFX count inline, set share identity/password and global private-key password, or use 'Clear settings…' (turns off the shared certificate folder and clears stored settings).\n" +
                    "• Disable CCS: Disables the provider while keeping a snapshot in Backups & Rollback.\n" +
                    "Every enable, reconfigure, disable, or clear operation saves a restoreable CCS configuration snapshot beforehand."),
                new("CCS Bindings vs. Store Files",
                    "• Top grid ('CCS bindings'): Shows every IIS binding with the CCS flag and which host-name.pfx / _.wildcard filename IIS will look up.\n" +
                    "• Bottom grid ('Store files'): Inventories all .pfx files in the CCS store folder, checking readability, private key presence, expiry, and whether the filename matches the certificate's DNS SANs/CN."),
                new("Managing Store Files Safely",
                    "• Import store file…: Copies a validated PFX into the CCS store named <host>.pfx only when that filename is unused. Manual imports never overwrite an existing file.\n" +
                    "• Fix selected name…: Renames a misnamed .pfx to match a DNS SAN on the certificate (preferring names used by active CCS bindings, or offering RenameChoiceDialog when multiple SANs apply).\n" +
                    "• Remove orphan file…: Backs up and removes a store .pfx that no CCS binding uses.\n" +
                    "Confirmed handoff renewals may replace the matching CCS file after recording a recoverable backup; renames and orphan deletions are also undoable under Backups & Rollback.")
            ]),

        new(
            HelpTopicKey.Renewal,
            "7. Renewal Posture & Handoff Tab",
            "Monitoring expiry risk and staging dry-run / single / batch PFX renewals.",
            [
                new("Handoff Folder Convention",
                    $"Drop pre-issued renewal PFX files into:\n  {s.HandoffFolder}\n" +
                    "(configurable under Settings…). Naming files as <host>.pfx (or exact SAN coverage) allows the app to automatically match handoff PFX files to expiring IIS bindings."),
                new("Renewal Posture Columns & Verdicts",
                    "Evaluates every IIS HTTPS binding against your configured Renewal Window (currently " + s.RenewalWindowDays + " days):\n" +
                    "• EXPIRED / Due within N days / Missing / OK status sorted with highest urgency at the top.\n" +
                    "• 'Handoff PFX' column shows whether a matching, valid, private-key-backed PFX is staged in the handoff folder."),
                new("External ACME Client",
                    "• Select the installed wacs.exe or Certify executable in Settings… and click 'Open ACME client…' on Renewal Posture.\n" +
                    "• Manage ACME accounts, issuance, and renewal configuration inside that client. Configure it to export PFX files to the renewal handoff folder; MICRON stores only the client path and never handles ACME account credentials."),
                new("Dry-Run Planning & Commits",
                    "• Plan renewal (dry run)…: Validates handoff PFX matching (prompting once via SecurePasswordDialog if password-protected) and shows step-by-step actions with zero disk/IIS writes.\n" +
                    "• Renew from handoff…: Commits renewal for the selected binding (either rotating the CCS store file or importing to LocalMachine\\My and rebinding IIS, with backup).\n" +
                    "• Renew all ready…: Opens BatchRenewalDialog to dry-run scan, supply an optional shared PFX password, selectively check ready bindings, and execute sequential commits.\n" +
                    "After committing LocalMachine renewals, the app can optionally restart the affected IIS site and re-verify live TLS automatically.")
            ]),

        new(
            HelpTopicKey.Backups,
            "8. Backups & Rollback Tab",
            "Per-binding JSON rollbacks, CCS configuration snapshot restore, CCS store-file undo, and pruning.",
            [
                new("1. Binding Backups",
                    "Every certificate assignment, LocalMachine renewal, added binding, or removed binding creates:\n" +
                    "• A timestamped v2 JSON record describing ONLY that one binding (site name, BindingInformation, full SslFlags, previous thumbprint/store, HTTP.sys mapping, and the recorded change).\n" +
                    "• A reference copy of applicationHost.config.\n" +
                    "Click 'Restore selected binding' to undo just that change without overwriting unrelated IIS changes made afterwards. For a certificate assignment it puts the previous certificate and HTTP.sys mapping back. For an added binding it removes the binding again, unless the binding gained SSL flags or a certificate since then. For a removed binding it adds the binding back, attaches the recorded certificate when that certificate is still in the store, and puts the recorded HTTP.sys mapping back.\n" +
                    "A record with no previous certificate and no mapping says 'Nothing to restore'. It is kept for the audit trail only, and the restore button reports that instead of running."),
                new("2. CCS Configuration Snapshots",
                    "Lists snapshots recorded before every CCS enable, reconfigure, disable, or clear action. Click 'Restore CCS settings…' to re-apply a previous Enabled state, StorePath, and ShareIdentity (note: passwords are never stored in snapshots, so enter passwords if required)."),
                new("3. CCS Store File Backups",
                    "Lists backups from store-file imports, rotations, renames, and orphan removals. Click 'Restore selected store file' to put the previous PFX bytes back or undo a rename/import."),
                new("Backup Health & Retention Pruning",
                    $"Each row displays a 'Restorable' check verifying backup integrity.\n" +
                    $"Current retention settings: {s.BackupRetentionDays} days (0 = keep forever), keeping at least {s.BackupKeepMinPerTarget} backup(s) per target. Click 'Prune old backups…' to preview and clean older records.")
            ]),

        new(
            HelpTopicKey.TlsAndFindings,
            "9. Live TLS (SNI) Verification, Findings & Reports",
            "Real handshake verification, topology conflict detection, and HTML/CSV/JSON exports.",
            [
                new("How Live TLS Verification Works",
                    "• Verify TLS (SNI): Probes all discovered bindings concurrently on the local server.\n" +
                    "• Verify Selected: Probes only the highlighted binding row.\n" +
                    "Connects locally to the binding's explicit IP (or 127.0.0.1 for wildcard * bindings) on the binding port, sending the binding HostName as TLS SNI when non-empty.\n" +
                    "Captures the live certificate even if expired, untrusted, or mismatched, then evaluates:\n" +
                    "  - Hostname match against SANs/CN (supports exact names and single leftmost wildcard *.example.com)\n" +
                    "  - Validity dates\n" +
                    "  - Offline X509Chain trust build (revocation checking is disabled because probe runs offline)\n" +
                    "  - TLS protocol (e.g. Tls13) and issuer.\n" +
                    "Results are cached across Refresh IIS and tagged '[stale]' if the binding's configured thumbprint changes."),
                new("Interactive Topology Findings (Quick Fixes)",
                    "Click 'Findings (N)' (or press F8) to open the filterable, color-coded Findings explorer covering:\n" +
                    "• Wrong certificate bound to a domain or subdomain (detected both statically on discovery and during live TLS probes)\n" +
                    "• Deprecated TLS 1.0/1.1 protocols or weak ciphers detected by 'Audit TLS / Ciphers…'\n" +
                    "• Expired, missing-store, or missing-private-key certificates on active bindings\n" +
                    "• Shared non-SNI IP:Port endpoint conflicts and duplicate host:port bindings\n" +
                    "• IIS vs. HTTP.sys mismatches or missing kernel mappings and CCS resolution/naming errors.\n" +
                    "Double-click any problem (or click 'Fix this problem…') to jump to the row and start the fix directly."),
                new("Accepted Risks (Suppressions)",
                    "Select a finding and click 'Accept risk…'. Enter a reason of at least 5 characters and a review date after today. The finding then leaves the Overview queue and the counts, but stays in Findings under 'Show accepted risks', where its reason and review date are shown. The change journal records 'Finding accepted risk' with the reason, the target and the review date.\n" +
                    "• Suppressions are keyed by category and target, so they survive Refresh IIS and a restart.\n" +
                    "• When the review date passes, the finding returns to the queue by itself. The suppression stays in %ProgramData%\\MICRON\\IIS-SSL-Manager\\finding-suppressions.json for the audit.\n" +
                    "• Select an accepted row and click 'Remove acceptance' to return it to the queue at once; that is journalled too.\n" +
                    "• The CLI audit does not apply suppressions."),
                new("Compliance Reports (HTML / CSV / JSON)",
                    "Click 'Export Report…' (or Ctrl+E) to generate a complete timestamped audit report containing bindings, TLS probe issuers/versions, HTTP.sys mappings, certificates, CCS posture, renewal readiness, and Findings in HTML (interactive styled summary), CSV, or structured JSON.")
            ]),

        new(
            HelpTopicKey.SecurityAndSettings,
            "10. Settings, Security & Passwords",
            "Application configuration paths and credential handling guarantees.",
            [
                new("Application Settings",
                    $"Open Settings… (from toolbar or File -> Settings…) to configure:\n" +
                    $"• Renewal warning window (days before expiry flagged as Due): {s.RenewalWindowDays}\n" +
                    $"• Renewal handoff folder: {s.HandoffFolder}\n" +
                    $"• Backup folder: {s.BackupFolder}\n" +
                    $"• Backup retention days (0 = never expire on age): {s.BackupRetentionDays}\n" +
                    $"• Minimum backups kept per target: {s.BackupKeepMinPerTarget}\n\n" +
                    $"Persisted as JSON at:\n  {AppSettingsService.DefaultSettingsPath}"),
                new("Password & Private-Key Security Guarantees",
                    "• PFX passwords and CCS share/key passwords entered in dialogs are captured into read-only SecureString instances, marshaled natively when needed, and immediately cleared/disposed.\n" +
                    "• Passwords are NEVER written to logs, JSON backups, CCS snapshots, or exported reports.\n" +
                    "• Imported PFX certificates in LocalMachine\\My use MachineKeySet without ExportableKey flags, protecting private keys on disk.")
            ]),

        new(
            HelpTopicKey.Troubleshooting,
            "11. Troubleshooting & Known Limitations",
            "Diagnosing common permission, IIS, HTTP.sys, CCS, and TLS issues.",
            [
                new("System Readiness Check",
                    "Choose Help → Run System Readiness Check… for one report covering elevation, IIS HTTPS bindings, HTTP.sys mappings, CCS access, backup-folder access, and ACME client/handoff readiness. Writable-folder checks use temporary files that are deleted immediately. Review Findings for settings or inventory read warnings."),
                new("Status bar says 'IIS discovery failed.'",
                    "Reading C:\\Windows\\System32\\inetsrv\\config\\applicationHost.config typically requires Administrator privileges. Click 'Relaunch as Administrator' in the bottom-right corner and accept the UAC prompt."),
                new("HTTP.sys discovery fails or shows parse warnings",
                    "Ensure the account can execute 'netsh http show sslcert' and query HKLM\\SYSTEM\\CurrentControlSet\\Services\\HTTP\\Parameters. On non-English Windows builds, structural block parsing recovers ip:port and hostname:port entries automatically; CCS port blocks rely on SslCcsBindingInfo registry confirmation."),
                new("TLS probe still shows the old certificate after renewal",
                    "HTTP.sys or the IIS worker/listener may cache an SSL session or handle. Right-click the binding row -> 'Restart IIS Site…' (or accept the automatic restart prompt during renewal) and run 'Verify Selected' again."),
                new("CCS bindings show Disabled / Unconfirmed / File Not Found",
                    "• IIS Central Certificate Store feature must be installed in Windows Features (Web-CertProvider).\n" +
                    "• Enable/configure CCS via the Central Certificate Store tab.\n" +
                    "• Verify store files follow <host>.pfx (or _.domain.tld.pfx for wildcards), contain an accessible private key, and use the CCS global private-key password if configured."),
                new("Certificate chain reports errors in isolated environments",
                    "Offline chain checks rely on the server's LocalMachine Intermediate & Trusted Root CA stores. Online CRL/OCSP revocation is intentionally not evaluated during discovery or TLS probing — perform an online trust verification separately when required.")
            ]),

        new(
            HelpTopicKey.Shortcuts,
            "12. Keyboard Shortcuts & UI Tips",
            "Productivity shortcuts, filtering syntax, sorting, and mouse actions.",
            [
                new("Keyboard Shortcuts",
                    "• F1          — Open this Help Center\n" +
                    "• F5          — Refresh IIS, Certificates, HTTP.sys, CCS, Renewal, and Backups\n" +
                    "• F8          — Open interactive Findings explorer\n" +
                    "• Ctrl+I      — Import PFX into LocalMachine\\My\n" +
                    "• Ctrl+E      — Export Compliance Report (HTML / CSV / JSON)\n" +
                    "• Ctrl+K      — Quick Launch Command Palette (search any tab or tool)\n" +
                    "• Ctrl+1..7   — Switch directly between Tabs 1 through 7\n" +
                    "• Alt+F4      — Exit application\n" +
                    "• Esc         — Close modal dialogs (Help, About, Settings, Details, Findings, CSR, Pickers)"),
                new("Grid Sorting & Filtering",
                    "• Column sorting: Click any column header to sort ascending/descending.\n" +
                    "• Multi-term filtering: Search bars split words by spaces and require EVERY word to match anywhere in the row (for example: 'contoso 443 expired'). Click 'Clear' to reset."),
                new("Mouse & Context Actions",
                    "• Double-click a row on HTTPS Bindings, LocalMachine Certificates, or CCS Store Files to open full Certificate Details.\n" +
                    "• Double-click a row in Findings (N) to jump straight to that binding/mapping and open its recommended quick fix.\n" +
                    "• Right-click rows for quick actions and one-click cross-tab navigation.\n" +
                    "• Click any truncated status banner on HTTP.sys, CCS, or Renewal tabs to open the full copyable text report.")
            ]),

        new(
            HelpTopicKey.FarmAndCli,
            "13. Web Farm (Multi-Server) & CLI Audit Mode",
            "Multi-server pure C# web-farm checks, drift remediation, and headless Task Scheduler automation (--audit / --renew-acme).",
            [
                new("Web Farm (Multi-Server) Tab",
                    "Compare HTTPS bindings, certificate thumbprints, expiry, and CCS status across multiple IIS nodes from one view:\n" +
                    "• Enter comma-separated hostnames (for example: localhost, web02, web03.corp.local) and click 'Check servers now' (or 'Save server list').\n" +
                    "• The local host is read directly via IIS APIs; remote hosts are queried concurrently in pure C# using Admin$ configuration + Remote Registry + CryptoAPI (zero PowerShell or external shell processes).\n" +
                    "• The consistency column highlights nodes in Red ('DRIFT') whenever servers serve different thumbprints or SSL modes for the same host:port, and Amber when a binding exists on only some servers.\n" +
                    "• Click 'Fix drift across servers…' to open the Farm Drift checklist dialog (with SCHANNEL TLS 1.2/1.0 policy parity across servers, per-row selection, and optional .pfx deployment).\n" +
                    "• Click 'Save list to a file…' to export the cross-server CSV inventory."),
                new("Simple View vs. IT Pro View & 3-Step Wizard",
                    "MICRO-ISS-Manager starts in Simple View by default so anyone can check website safety without technical clutter:\n" +
                    "• Top Front Hero Card ('IIS Security Patches'): Highlights missing Windows/IIS CVEs and CVSS scores, with one-click 'Install / Force Patches…' (via Windows Update Agent COM, Force All Pending Security Updates, offline .msu, or offline MSRC JSON feed import/export) and CSV export.\n" +
                    "• Visual Website Cards, 'Turn On HTTPS…' on HTTP-only sites, and Home quick actions for ACME, Reachability, and Recommended Server Security Pack.\n" +
                    "• 'IT Pro View' toggle (top bar): Unlocks the full MenuStrip, Certificates tab, Advanced tools (HTTP.sys, Shared Folder/CCS, HTTP Coverage, Web Farm), CIS IIS 10 Checklist scorecard, Automatic Daily Audits scheduler, and Diagnostics Bundle (.zip) export."),
                new("Headless CLI Audit Mode (Task Scheduler / CI)",
                    "Run MICRO-ISS-Manager.exe headlessly without launching the desktop UI (or configure automatically from View → Automatic Daily Audits…):\n" +
                    "  MICRO-ISS-Manager.exe --audit [--renew-acme] [--tls] [--tls-audit] [--export report.zip] [--window 30] [--fail-on-warn]\n\n" +
                    "Flags:\n" +
                    "  --audit           Runs IIS/HTTP.sys/CCS/Renewal/Patch discovery & prints Findings summary\n" +
                    "  --renew-acme      Auto-renews managed Let's Encrypt certificates within the renewal window\n" +
                    "  --renew-handoff   Auto-installs verified vendor .pfx files from the Handoff folder\n" +
                    "  --webhook-digest  Posts webhook alerts only when issues or score drop appear\n" +
                    "  --tls           Also probes live TLS (SNI) on every discovered binding\n" +
                    "  --tls-audit     Audits TLS 1.0/1.1/1.2/1.3 & weak cipher compliance per binding\n" +
                    "  --export <path>        Saves a full .pdf, .json, .csv, .html, or complete diagnostics .zip bundle\n" +
                    "  --export-dir <folder>  Archives daily PDF compliance reports automatically (with --export-keep N days)\n" +
                    "  --window <days> Overrides the Settings renewal warning window\n" +
                    "  --fail-on-warn  Causes Warnings or due renewals to return exit code 2\n\n" +
                    "Automation Exit Codes:\n" +
                    "  0 = Healthy (no Critical findings; or Warnings ignored without --fail-on-warn)\n" +
                    "  2 = Critical findings / host mismatches / TLS compliance / unpatched CVE issues detected\n" +
                    "  3 = Discovery/runtime error (for example missing Administrator permissions)")
            ]),

        new(
            HelpTopicKey.HttpCoverage,
            "14. HTTP Coverage Tab",
            "Plain HTTP endpoints, live checks, and how coverage findings are raised.",
            [
                new("What the Tab Lists",
                    "One row for every IIS binding that does not use HTTPS, including port 80 and any other plain HTTP binding:\n" +
                    "• Site, Endpoint, Host name, Port, Binding: the endpoint as IIS holds it.\n" +
                    "• HTTPS binding: Yes when the same site also has an HTTPS binding.\n" +
                    "• Assessment: No HTTPS (red), Plain HTTP alongside HTTPS (amber), or Loopback only (normal, informational).\n" +
                    "• Live check and Checked: the last result and when it ran. Both stay after Refresh IIS."),
                new("Check Endpoints",
                    "Click 'Check endpoints' to send a request to every listed endpoint from this computer. The check uses HEAD, falls back to GET when HEAD is refused, waits 8 seconds, and does not follow redirects. Each row then shows one of:\n" +
                    "• Serves plain HTTP, or Serves plain HTTP (sign-in required)\n" +
                    "• Answers 404 (no page), or Answers <status>\n" +
                    "• Redirects to HTTPS (301/302/303/307/308)\n" +
                    "• Redirects to plain HTTP, or Redirects to another host (unsafe)\n" +
                    "• No answer (timed out) or No answer (<error>)"),
                new("How Findings Use the Results",
                    "• A site with no HTTPS binding raises a Warning. The first five sites are listed one by one; the rest appear in one summary finding.\n" +
                    "• Sites that serve both HTTP and HTTPS raise one summary Warning.\n" +
                    "• Loopback-only endpoints are Info and stay out of the Overview queue.\n" +
                    "• A live check that redirects to HTTPS removes that endpoint's warning. A redirect to another host does not, because the plain HTTP endpoint still answers.\n" +
                    "Click the banner above the grid to read the full summary text, and use the filter bar to narrow the list."),
                new("Apply HSTS and the HTTPS Redirect",
                    "Select one row and click 'Apply HSTS / HTTPS redirect…' to change that website's web.config. The page shows the file path and the exact text it will write, and lets you choose HSTS, the redirect, or both.\n" +
                    "• HSTS adds a Strict-Transport-Security header with max-age=31536000.\n" +
                    "• The redirect adds one permanent rule named 'MICRON redirect HTTP to HTTPS'. It sends HTTP requests to https://{HTTP_HOST}/{R:1}. The site needs the IIS URL Rewrite module; without it, IIS ignores the rule.\n" +
                    "Before any write, the current web.config is copied to the backup folder and read back with a SHA-256 hash. After the write, the file is read back again to confirm both settings. A failed read-back puts the original bytes back. The change is recorded in the journal. Restart the site or recycle its application pool to load it."),
                new("Restore a web.config Backup",
                    "Select a row and click 'Restore web.config…' to list the recorded backups for that site's file. Pick one and confirm. Before the write, the backup copy is read and its SHA-256 is compared with the recorded hash. After the write, the file is read back and hashed again; a mismatch is reported and the restore is marked failed. If the file did not exist before the original change, the restore removes it instead of copying a file back. A record whose backup check failed is not restored. The result is written to the change journal. Restart the site or recycle its application pool afterwards."),
                new("Limits",
                    "The check runs from this computer over plain HTTP. It does not follow the redirect to test the HTTPS target. It does not add bindings, and it does not install URL Rewrite. Use 'Open IIS Manager…' or the Bindings tab to add or change bindings, then Refresh IIS. The redirect rule matches every HTTP path, so put an exception above it for an HTTP-01 ACME challenge path if this site uses one. The write keeps the original XML declaration; a file that declares a legacy encoding is still written as UTF-8.")
            ]),

        new(
            HelpTopicKey.Journal,
            "15. Change Journal & Audit Trail",
            "What the journal records, where it lives, how to read and verify it, and what the hash chain can and cannot prove.",
            [
                new("What Is Recorded",
                    "The journal keeps one line for each change the app makes: certificate assignment, certificate removal, SSL mode change, HTTP.sys mapping sync and removal, CCS store file import, rename, removal and restore, renewal commit, and binding rollback.\n" +
                    "Each line holds the time, time zone, action, target, detail, verification text, result, user, machine, and two hashes. It never stores passwords, private keys, or certificate contents."),
                new("Where It Lives",
                    $"The journal is written to:\n  {ChangeJournalService.FilePath}\n" +
                    "It is append-only, one JSON object per line, and it stays after the app closes. A failed journal write does not block or undo the change it describes."),
                new("View and Export",
                    "• File → View Change Journal… opens a read-only view, newest first, with a Chain column (Hashed or Legacy (no hash)).\n" +
                    "• 'Verify chain' recomputes the hashes and reports the first line that does not fit.\n" +
                    "• 'Export…' writes CSV or JSON. File → Export Change Journal… does the same from the main window. The CSV includes both hashes."),
                new("Time Zone",
                    "New entries are written in UTC and store their zone. Entries written before the zone field existed show '(zone not recorded)' in the Time column and in the CSV, because their zone cannot be known."),
                new("Hash Chain and Its Limits",
                    "Each entry carries a SHA-256 hash of the entry before it, so Verify finds a line that was edited, removed in the middle, or reordered. It cannot prove the file is complete: a removed tail leaves a shorter chain that still verifies. It cannot prove the file is authentic either: the hash has no secret key, so anyone with write access can rebuild the whole chain. Legacy entries have no hash and are counted but not checked. The time zone is not part of the hash. Export the journal on a schedule and keep the export elsewhere for stronger evidence."),
                new("Retention",
                    "The journal never deletes itself. Export it on a schedule, keep the export, and archive or remove the live file only as part of your own retention policy.")
            ]),

        new(
            HelpTopicKey.TlsHardening,
            "16. TLS Hardening (SCHANNEL)",
            "Turning off weak protocols, ciphers and hashes for the whole machine, with a backup and a read-back check.",
            [
                new("What It Changes",
                    "Open it from View → Harden TLS (SCHANNEL)… or the 'Harden TLS…' button on HTTPS Bindings. The modern profile writes these SCHANNEL values for both the server and the client side:\n" +
                    "• SSL 2.0, SSL 3.0, TLS 1.0 and TLS 1.1: off.\n" +
                    "• TLS 1.2 and TLS 1.3: on.\n" +
                    "• RC4, RC2, 3DES (written as both 'Triple DES 168' and its older name 'Triple DES 168/168'), DES and NULL ciphers: off.\n" +
                    "• MD5 hash: off.\n" +
                    "• Cipher suite order: TLS 1.3 suites first, then ECDHE with AES-GCM only. No CBC, no DHE and no static RSA key exchange.\n" +
                    "This closes DROWN (SSL 2.0), POODLE (SSL 3.0), FREAK and Logjam (export suites and TLS 1.0/1.1), and BEAST (TLS 1.0 and CBC suites).\n" +
                    "When SCHANNEL policy does not turn these off, Overview and the CLI audit show a TLS hardening finding. That finding opens this page."),
                new("Profiles",
                    "The page has two profiles. **Modern (recommended)** turns off SSL 2.0/3.0, TLS 1.0/1.1, RC4, RC2, 3DES, DES and NULL, turns off MD5, keeps TLS 1.2/1.3, and lists only TLS 1.3 and ECDHE AES-GCM suites. **Compatibility (keeps TLS 1.0/1.1)** turns off the same weak ciphers and hashes, but leaves TLS 1.0 and 1.1 on and adds AES-CBC and static RSA suites so old clients can connect. The audit still warns about TLS 1.0/1.1 while the compatibility profile is active. Choose the profile in the list above the grid; the preview, backup, apply and export all use the selected profile."),
                new("Before You Apply",
                    "• The change is machine-wide. Every site and every other program on this server uses the same SCHANNEL settings.\n" +
                    "• Apply needs administrator rights. The button is disabled until the app runs elevated.\n" +
                    "• A JSON backup of the current values is written to the backup folder before any value changes. If the backup cannot be written, nothing is changed.\n" +
                    "• After applying, restart IIS or Windows, then run Audit TLS / Ciphers and Verify TLS to confirm what clients receive."),
                new("Read-Back Check",
                    "After writing, the dialog reads every value again and compares it with the target. The result names any value that did not stick, and the change journal records the same text. A restore is checked the same way: the dialog compares every value with the backup and names any value that another policy changed back. The grid marks a row green when it matches and amber when it does not. In the grid, a value reads by its own name, so 'DisabledByDefault = 0' shows as '0 (not disabled by default)'."),
                new("Restore and Export",
                    "• Restore from backup… puts back the values in a backup JSON file, including deleting values that did not exist before.\n" +
                    "• Export .reg… writes the target state as a registry file, for review by another administrator or for a manual import."),
                new("Limits",
                    "This does not change IIS bindings, certificates or HSTS. It does not choose a profile per site. TLS 1.3 keys and suites are ignored on Windows Server 2019 and earlier, so an older server keeps its current TLS 1.2 behaviour. The modern list has no DHE suite; a client that needs DHE cannot connect after the change. Test one server before you apply the change to a farm.")
            ]),

        new(
            HelpTopicKey.CisChecklist,
            "18. CIS IIS 10 Hardening Checklist",
            "A checklist of the automated CIS IIS 10 controls that live in applicationHost.config, with a checkbox per control, a configuration backup and a read-back.",
            [
                new("What the Checklist Shows",
                    "Open it from View → CIS IIS 10 Checklist…. Every row names the CIS number, the level (L1 or L2), the control, the current value on this server, the target value and the state. A row is Compliant when the current value already matches the target; otherwise it is Not compliant. Rows are grouped by what MICRON can do:\n" +
                    "• IIS configuration rows can be changed here; check the box and choose 'Apply selected changes…'\n" +
                    "• HSTS and TLS protocol/cipher rows are handled by other workflows and say where to open them.\n" +
                    "• Manual rows need a person, for example host headers, WebDAV, clear-text credentials and the log folder."),
                new("What Apply Changes",
                    "MICRON writes these machine-wide IIS settings from one commit: directory browsing off (1.3), remote detailed errors hidden (3.4), X-Powered-By removed (3.11), Server header removed (3.12), maximum URL (4.2) and query string (4.3) lengths, non-ASCII URLs rejected (4.4), double-encoded requests rejected (4.5), TRACE denied (4.6), unlisted file extensions rejected (4.7), and unlisted ISAPI (4.9) and CGI (4.10) extensions denied.\n" +
                    "4.7 can block downloads and unknown handlers. Test the site after the change. The other controls rarely change application behaviour."),
                new("Backup, Read-Back and Journal",
                    "Before any write, MICRON copies applicationHost.config to the backup folder and reads the copy back. If the copy does not match, nothing is changed. After the commit, every selected control is read from IIS again; the result names any control that still does not match. The change journal records the CIS numbers, the result and the backup path."),
                new("Health Finding",
                    "Overview and Findings show one warning when an automated IIS control does not match, for example 'CIS IIS 10 baseline - IIS configuration (machine-wide)'. The row names up to five controls that do not match. Double-click it, or choose Open CIS checklist, to open the checklist and read the current values. A control that IIS could not read is not reported as a finding; the checklist shows it as 'Could not read'. You can accept the risk like any other finding."),
                new("Limits",
                    "This is not a full CIS benchmark. It covers the IIS configuration controls that can be read and written safely from applicationHost.config, plus pointers to the existing TLS Hardening and HSTS workflows. It does not change file permissions, application pools, database users, FTP, logging folders or .NET Framework versions, and it does not score the server. A group policy that locks a section stops its change; the error names the section. Test on one server before you apply the checklist to a farm.")
            ]),

        new(
            HelpTopicKey.Baseline,
            "17. Baseline & Drift",
            "Save the server state as a baseline, then list what changed in bindings, TLS flags, HTTP.sys mappings and CCS settings.",
            [
                new("What a Baseline Holds",
                    "Open View → Saved Baseline && Drift…. A baseline stores:\n" +
                    "• Every HTTPS binding: site, protocol, binding information, SSL flags (SNI and CCS), certificate thumbprint and store.\n" +
                    "• Every plain HTTP binding: site and binding information.\n" +
                    "• Every HTTP.sys SSL mapping: key, type, certificate thumbprint and store.\n" +
                    "• CCS settings: state, store path, identity name, and whether a share password and a private-key password are configured.\n" +
                    "It never stores a password or a private key. The file is JSON, at %ProgramData%\\MICRON\\IIS-SSL-Manager\\baseline.json."),
                new("Save and Compare",
                    "• 'Save current as baseline…' asks first, then replaces the file. It changes nothing on the server.\n" +
                    "• The page compares the baseline with the discovery data already on screen. Use Refresh IIS first when the server changed.\n" +
                    "• Each difference is one row: Category, Target, Change (Added, Removed or Changed), Baseline value and Now value. A changed SSL flag and a changed certificate on the same binding are two rows.\n" +
                    "• A thumbprint compares without case, so AAA111 and aaa111 are the same certificate.\n" +
                    "• Export drift CSV… writes the rows for a ticket or an audit."),
                new("Limits",
                    "The baseline is one file per computer. It does not watch for changes in the background, and it does not roll anything back. It reads discovery data only, so a failed IIS read shows as a change and must be checked before you act on it. Certificate renewal changes the thumbprint, which is normal drift; confirm the new certificate before you treat it as a fault.")
            ]),

        new(
            HelpTopicKey.AcmeAndNative,
            "19. Free Public Certificates (ACME) & Native Engine",
            "Built-in pure C# Let's Encrypt & custom ACME issuance, EAB/DNS-01, port-80 pre-flight test, managed renewals, and Demo Mode.",
            [
                new("Built-in ACME v2 & Enterprise CA Wizard",
                    "Open from Home ('4. Get a Free Let's Encrypt Cert'), Step 1 of the 3-Step Certificate Wizard, or View → Get Free Let's Encrypt / ACME Certificate…:\n" +
                    "• Supports Let's Encrypt Staging/Production plus optional Custom ACME Directory URL and External Account Binding (EAB Key ID + HMAC) under Enterprise / Wildcard options.\n" +
                    "• Supports HTTP-01 site-root verification (with automatic port-80 pre-flight check before Production requests and built-in redirect exception '^/\\.well-known/acme-challenge/' in HTTPS redirect rules) and guided DNS-01 TXT verification for *.wildcard domains.\n" +
                    "• Installs the signed certificate + intermediate chain into LocalMachine\\My and optionally attaches it to the selected IIS binding with a backup and live TLS check."),
                new("Managed Auto-Renewals & --renew-acme",
                    "Use the 'Managed Auto-Renewals' tab inside the ACME dialog to inspect saved profiles, switch Staging → Production, renew due certs now, or remove schedules. Enable '--renew-acme' inside View → Automatic Daily Audits… for automated Task Scheduler renewals."),
                new("Native httpapi.dll & Demo / Practice Mode",
                    "• HTTP.sys reads, writes, and deletes try the native Windows HTTP Server API (httpapi.dll) directly before falling back to netsh.exe.\n" +
                    "• Toggle View → Toggle Demo / Practice Mode (or 'Try Demo Mode' when IIS is absent) to practice inspecting Safe, Expiring, Expired, and No-HTTPS sample websites with zero server changes.")
            ]),

        new(
            HelpTopicKey.ReachabilityAndSecurityPack,
            "20. External Reachability, Security Pack & Shortcuts",
            "Diagnosing DNS/firewall/TLS reachability, applying unified TLS + CIS IIS hardening, Ctrl+K launcher, and Home change deltas.",
            [
                new("External Reachability Check",
                    "Open from Home ('5. Check Internet & Firewall') or View → Check External Reachability (DNS / Firewall)…:\n" +
                    "• Compares resolved DNS IPv4/IPv6 addresses with this machine's active network adapters to detect NAT or stale DNS.\n" +
                    "• Inspects Windows Firewall inbound rules natively via HNetCfg.FwPolicy2 COM.\n" +
                    "• Connects to the resolved public/external IP on port 443 and compares the served TLS certificate against IIS."),
                new("Recommended Server Security Pack",
                    "Open from Home ('6. Protect This Server') or View → Recommended Server Security Pack… to preview and apply Modern SCHANNEL TLS hardening together with low-risk CIS IIS 10 controls (leaving strict extension blocking 4.7 optional) after automatic backups."),
                new("Ctrl+K Command Palette & Last-Check Change Delta",
                    "• Press Ctrl+K (or View → Quick Launch Commands…) to jump to any tab, check, or wizard by keyword.\n" +
                    "• Home automatically tracks changes against your previous IIS check and links to a read-only drift comparison when anything changes.")
            ])
    ];
}
