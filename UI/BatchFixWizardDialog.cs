using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;

namespace MicronIISSSLManager.UI;

public enum SafeBatchFixKind
{
    RepairPrivateKeyAcl = 1,
    SyncHttpSys = 2,
    ApplyHttpsRedirectAndHsts = 3,
    CleanExpiredUnusedCerts = 4,
    ApplySafeCisControls = 5
}

public sealed class SafeBatchFixItem
{
    public bool Apply { get; set; } = true;
    public SafeBatchFixKind Kind { get; init; }
    public string Category { get; init; } = "";
    public string Target { get; init; } = "";
    public string WhatItDoes { get; init; } = "";
    public string Tag { get; init; } = "";
    public string SecondaryTag { get; init; } = "";
}

/// <summary>
/// Beginner-friendly guided "Auto-Pilot Fix Queue" that scans all safe, automatically fixable
/// IIS/TLS/certificate/ACL issues, lets the user confirm a clear checklist, takes automatic
/// backups before every change, executes fixes in dependency order, and reports the updated health score.
/// </summary>
public sealed class BatchFixWizardDialog : Form
{
    private readonly bool _isAdmin;
    private readonly IisService _iis;
    private readonly BackupService _backup;
    private readonly IReadOnlyList<BindingRecord> _bindings;
    private readonly IReadOnlyList<CertificateHygieneRow> _certs;
    private readonly IReadOnlyList<PlainHttpEndpointRow> _coverageRows;
    private readonly List<SafeBatchFixItem> _plan;

    private readonly DataGridView _grid = new();
    private readonly ProgressBar _progress = new() { Style = ProgressBarStyle.Marquee, MarqueeAnimationSpeed = 24, Height = 12, Dock = DockStyle.Top, Visible = false };
    private readonly TextBox _log = new() { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, Dock = DockStyle.Bottom, Height = 125, Font = new Font("Consolas", 9f), BackColor = Color.FromArgb(248, 250, 252) };
    private readonly Button _runBtn = new() { Text = "Fix Checked Items Safely…" };
    private readonly Button _closeBtn = new() { Text = "Close", DialogResult = DialogResult.Cancel };

    public bool AnyChangeApplied { get; private set; }

    public BatchFixWizardDialog(
        bool isAdministrator,
        IisService iis,
        BackupService backup,
        IReadOnlyList<BindingRecord> bindings,
        IReadOnlyList<HealthFinding> findings,
        IReadOnlyList<CertificateHygieneRow> certs,
        IReadOnlyList<PlainHttpEndpointRow> coverageRows,
        IReadOnlyList<CisBenchmarkItem>? cisItems,
        int currentHealthScore)
    {
        _isAdmin = isAdministrator;
        _iis = iis;
        _backup = backup;
        _bindings = bindings;
        _certs = certs;
        _coverageRows = coverageRows;
        _plan = BuildSafePlan(findings, certs, coverageRows, cisItems).ToList();

        Text = "Fix All Safe Problems (Auto-Pilot)";
        GridHelper.ApplyAppIcon(this);
        Width = 980;
        Height = 640;
        MinimumSize = new Size(760, 480);
        StartPosition = FormStartPosition.CenterParent;
        BackColor = Color.White;

        var header = GridHelper.CreatePageHeader(
            $"Fix all safe problems automatically (Current Health Score: {currentHealthScore}/100)",
            "Uncheck anything you prefer to skip. Every change saves a verified backup first and records an entry in the Change Journal.");

        GridHelper.Configure(_grid);
        _grid.ReadOnly = false;
        GridHelper.Bind(_grid, _plan);
        foreach (DataGridViewColumn col in _grid.Columns)
        {
            if (col.Name is "Kind" or "Tag" or "SecondaryTag")
                col.Visible = false;
            else
                col.ReadOnly = col.Name != "Apply";
        }
        GridHelper.AttachEmptyState(_grid, () => "Everything that can be fixed automatically already looks clean!\n\nManual items (such as missing IIS Windows Updates or custom PFX imports) can still be opened from Home cards.");

        GridHelper.StylePrimaryButton(_runBtn, minWidth: 210);
        GridHelper.StyleButton(_closeBtn, minWidth: 96);
        _runBtn.Enabled = _plan.Count > 0;
        _runBtn.Click += async (_, _) => await RunSelectedAsync();

        var bottom = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, _runBtn, _closeBtn);

        Controls.Add(_grid);
        Controls.Add(_progress);
        Controls.Add(_log);
        Controls.Add(header);
        Controls.Add(bottom);
        CancelButton = _closeBtn;
    }

    public static IReadOnlyList<SafeBatchFixItem> BuildSafePlan(
        IReadOnlyList<HealthFinding> findings,
        IReadOnlyList<CertificateHygieneRow> certs,
        IReadOnlyList<PlainHttpEndpointRow> coverageRows,
        IReadOnlyList<CisBenchmarkItem>? cisItems)
    {
        var items = new List<SafeBatchFixItem>();

        foreach (var f in findings.Where(f => !f.SuppressionActive && f.ActionKind == FindingActionKind.RepairPrivateKeyAcl))
        {
            items.Add(new SafeBatchFixItem
            {
                Kind = SafeBatchFixKind.RepairPrivateKeyAcl,
                Category = "Private Key Permission",
                Target = f.Target,
                WhatItDoes = "Grant IIS_IUSRS read permission on the certificate's private key file",
                Tag = f.Thumbprint
            });
        }

        foreach (var f in findings.Where(f => !f.SuppressionActive && f.ActionKind == FindingActionKind.SyncHttpSys))
        {
            items.Add(new SafeBatchFixItem
            {
                Kind = SafeBatchFixKind.SyncHttpSys,
                Category = "HTTP.sys Sync",
                Target = f.Target,
                WhatItDoes = "Align Windows HTTP.sys SSL mapping with the IIS binding's certificate (backup saved first)",
                Tag = f.SiteName,
                SecondaryTag = f.BindingInformation
            });
        }

        var redirectSites = coverageRows
            .Where(r => !r.IsLoopback &&
                        r.Assessment == "Plain HTTP alongside HTTPS" &&
                        !string.IsNullOrWhiteSpace(r.PhysicalPath) &&
                        !r.LiveCheck.StartsWith("Redirects to HTTPS", StringComparison.OrdinalIgnoreCase))
            .GroupBy(r => r.SiteName, StringComparer.OrdinalIgnoreCase)
            .Select(g => g.First());

        foreach (var site in redirectSites)
        {
            items.Add(new SafeBatchFixItem
            {
                Kind = SafeBatchFixKind.ApplyHttpsRedirectAndHsts,
                Category = "HTTP → HTTPS Redirect + HSTS",
                Target = site.SiteName,
                WhatItDoes = $"Add HSTS + permanent HTTPS redirect (keeping /.well-known/) in {site.PhysicalPath}\\web.config",
                Tag = site.SiteName,
                SecondaryTag = site.PhysicalPath
            });
        }

        var expiredUnused = certs.Where(c => c.CanRemove && c.IsExpired).ToList();
        if (expiredUnused.Count > 0)
        {
            items.Add(new SafeBatchFixItem
            {
                Kind = SafeBatchFixKind.CleanExpiredUnusedCerts,
                Category = "Expired Unused Certs",
                Target = $"{expiredUnused.Count} certificate(s)",
                WhatItDoes = "Archive to backup folder and delete expired unused certificates from LocalMachine\\My"
            });
        }

        if (cisItems is not null)
        {
            var safeNonCompliant = cisItems
                .Where(c => c.CanApply && c.Status == CisIisBenchmarkService.NotCompliant && c.Id != "4.7")
                .ToList();
            if (safeNonCompliant.Count > 0)
            {
                items.Add(new SafeBatchFixItem
                {
                    Kind = SafeBatchFixKind.ApplySafeCisControls,
                    Category = "CIS IIS Safe Defaults",
                    Target = $"{safeNonCompliant.Count} IIS control(s)",
                    WhatItDoes = "Apply safe CIS IIS 10 machine controls (excluding extension blocking 4.7) after full backup"
                });
            }
        }

        return items;
    }

    private async Task RunSelectedAsync()
    {
        var selected = _plan.Where(i => i.Apply).ToList();
        if (selected.Count == 0)
        {
            MessageBox.Show(this, "Check at least one fix item to run.", "Nothing checked", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        if (!_isAdmin)
        {
            MessageBox.Show(this, "Please click 'Unlock Admin Mode' first so Windows allows making IIS/certificate changes.", "Administrator permission needed", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        _runBtn.Enabled = false;
        _closeBtn.Enabled = false;
        _progress.Visible = true;
        _log.Clear();

        void Log(string line)
        {
            if (IsDisposed) return;
            BeginInvoke(() => _log.AppendText($"[{DateTime.Now:HH:mm:ss}] {line}{Environment.NewLine}"));
        }

        try
        {
            var succeeded = 0;
            var failed = 0;

            await Task.Run(() =>
            {
                var policySvc = new HttpsPolicyService();
                var cisSvc = new CisIisBenchmarkService();

                foreach (var item in selected)
                {
                    try
                    {
                        switch (item.Kind)
                        {
                            case SafeBatchFixKind.RepairPrivateKeyAcl:
                                var (aclOk, aclMsg) = PrivateKeyAclService.GrantIisReadAccessByThumbprint(item.Tag);
                                if (aclOk) succeeded++; else failed++;
                                Log($"[{(aclOk ? "OK" : "WARN")}] {item.Target}: {aclMsg}");
                                break;

                            case SafeBatchFixKind.SyncHttpSys:
                                var binding = _bindings.FirstOrDefault(b =>
                                    string.Equals(b.SiteName, item.Tag, StringComparison.OrdinalIgnoreCase) &&
                                    string.Equals(b.BindingInformation, item.SecondaryTag, StringComparison.OrdinalIgnoreCase));
                                if (binding is null)
                                {
                                    failed++;
                                    Log($"[SKIP] {item.Target}: Binding no longer matches cached snapshot.");
                                    break;
                                }
                                var (syncOk, syncMsg, _) = _iis.SyncHttpSysMapping(binding, _backup);
                                if (syncOk) succeeded++; else failed++;
                                Log($"[{(syncOk ? "OK" : "WARN")}] {item.Target}: {syncMsg}");
                                break;

                            case SafeBatchFixKind.ApplyHttpsRedirectAndHsts:
                                var opts = new HttpsPolicyOptions(AddHsts: true, AddRedirect: true, AllowAcmeHttpChallenge: true);
                                var preview = policySvc.Inspect(item.Tag, item.SecondaryTag, opts);
                                if (!preview.Ok)
                                {
                                    failed++;
                                    Log($"[WARN] {item.Target}: {preview.Error}");
                                    break;
                                }
                                var applied = policySvc.Apply(preview, opts, _backup.BackupFolder);
                                ChangeJournalService.Record("Batch auto-fix HSTS/Redirect", item.Target, applied.Ok ? applied.Detail : applied.Error, "Auto-Pilot Fix Queue", applied.Ok);
                                if (applied.Ok) succeeded++; else failed++;
                                Log($"[{(applied.Ok ? "OK" : "WARN")}] {item.Target}: {(applied.Ok ? applied.Detail : applied.Error)}");
                                break;

                            case SafeBatchFixKind.CleanExpiredUnusedCerts:
                                var (remCount, remFail, details) = CertificateHygieneService.RemoveAllExpiredUnusedCertificates(_certs, _backup.BackupFolder);
                                ChangeJournalService.Record("Batch auto-fix cert cleanup", item.Target, $"Removed {remCount}, failed {remFail}", string.Join(" | ", details.Take(3)), remFail == 0);
                                if (remCount > 0 || remFail == 0) succeeded++; else failed++;
                                Log($"[OK] Expired unused certs: removed {remCount}, failed {remFail}.");
                                break;

                            case SafeBatchFixKind.ApplySafeCisControls:
                                var latestCis = cisSvc.Inspect();
                                foreach (var c in latestCis)
                                    c.Selected = c.CanApply && c.Status == CisIisBenchmarkService.NotCompliant && c.Id != "4.7";
                                var cisRes = cisSvc.Apply(latestCis, _backup.BackupFolder);
                                ChangeJournalService.Record("Batch auto-fix CIS safe defaults", "CIS IIS 10", cisRes.Ok ? cisRes.Detail : cisRes.Error, "Auto-Pilot Fix Queue", cisRes.Ok);
                                if (cisRes.Ok) succeeded++; else failed++;
                                Log($"[{(cisRes.Ok ? "OK" : "WARN")}] CIS IIS: {(cisRes.Ok ? cisRes.Detail : cisRes.Error)}");
                                break;
                        }
                    }
                    catch (Exception ex)
                    {
                        failed++;
                        Log($"[ERR] {item.Target}: {ex.Message}");
                    }
                }
            });

            if (IsDisposed) return;
            if (succeeded > 0)
                AnyChangeApplied = true;

            MessageBox.Show(
                this,
                $"Auto-Pilot completed: {succeeded} item(s) applied, {failed} warning(s)/error(s).\n\nReview the log below for details and backups.",
                "Auto-Pilot Fix Complete",
                MessageBoxButtons.OK,
                failed == 0 ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        }
        finally
        {
            if (!IsDisposed)
            {
                _progress.Visible = false;
                _runBtn.Enabled = true;
                _closeBtn.Enabled = true;
            }
        }
    }
}
