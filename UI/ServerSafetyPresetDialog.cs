using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;

namespace MicronIISSSLManager.UI;

/// <summary>
/// Plain-English unified server security preset combining SCHANNEL TLS hardening (turning off
/// SSL 2/3, TLS 1.0/1.1, and weak ciphers) and safe CIS IIS 10 machine defaults (leaving risky
/// extension allow-listing unchecked unless requested) after saving full backups first.
/// </summary>
public sealed class ServerSafetyPresetDialog : Form
{
    private readonly bool _isAdmin;
    private readonly string _backupFolder;
    private readonly Action<string, string, string, bool, string> _journal;
    private readonly CisIisBenchmarkService _cisService = new();
    private readonly IRegistryStore _registry = new WindowsRegistryStore();

    private readonly RadioButton _recommendedModern = new()
    {
        Text = "Recommended Modern Protection (TLS 1.2 & 1.3 only + CIS IIS Safe Defaults)",
        Checked = true,
        AutoSize = true,
        Font = new Font("Segoe UI", 9.5f, FontStyle.Bold)
    };
    private readonly RadioButton _compatibility = new()
    {
        Text = "Compatibility Mode (keeps TLS 1.0/1.1 for legacy clients + removes RC4/3DES/SSLv3 + CIS Safe Defaults)",
        AutoSize = true
    };
    private readonly CheckBox _includeCis = new()
    {
        Text = "Apply safe CIS IIS 10 hardening controls (hide Server/X-Powered-By headers, block TRACE, limit URL/query lengths, disable directory browsing)",
        Checked = true,
        AutoSize = true
    };
    private readonly CheckBox _include47 = new()
    {
        Text = "Advanced: Also block unlisted file extensions in IIS (CIS 4.7 — may break custom downloads until tested)",
        Checked = false,
        AutoSize = true
    };
    private readonly Label _statusLabel = new() { AutoSize = true, MaximumSize = new Size(640, 0) };
    private readonly Button _applyBtn = new() { Text = "Apply Security Pack…" };
    private readonly Button _undoTlsBtn = new() { Text = "Undo TLS Change…", Enabled = false };
    private readonly Button _restartW3SvcBtn = new() { Text = "Restart W3SVC…" };
    private string _lastTlsBackupJson = "";

    public bool Changed { get; private set; }

    public ServerSafetyPresetDialog(
        bool isAdministrator,
        string backupFolder,
        Action<string, string, string, bool, string> journal)
    {
        _isAdmin = isAdministrator;
        _backupFolder = backupFolder;
        _journal = journal;

        Text = "Recommended Server Security Pack";
        GridHelper.ApplyAppIcon(this);
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        StartPosition = FormStartPosition.CenterParent;
        AutoSize = true;
        AutoSizeMode = AutoSizeMode.GrowAndShrink;
        Padding = new Padding(16);
        BackColor = Color.White;

        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1
        };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

        var intro = new Label
        {
            AutoSize = true,
            MaximumSize = new Size(660, 0),
            Margin = new Padding(0, 0, 0, 10),
            Text = "Tighten both Windows TLS encryption (SCHANNEL) and IIS configuration in one simple step. Full backups are written automatically before any change."
        };

        var banner = GridHelper.CreateBanner(_statusLabel, shaded: true);

        _recommendedModern.Margin = new Padding(0, 6, 0, 4);
        _compatibility.Margin = new Padding(0, 0, 0, 10);
        _includeCis.Margin = new Padding(0, 4, 0, 4);
        _include47.Margin = new Padding(18, 0, 0, 10);
        _includeCis.CheckedChanged += (_, _) => _include47.Enabled = _includeCis.Checked;

        _applyBtn.Enabled = _isAdmin;
        _applyBtn.Click += async (_, _) => await ApplyPresetAsync();
        GridHelper.StyleDangerButton(_undoTlsBtn, minWidth: 155);
        _undoTlsBtn.Click += (_, _) => UndoLastTls();
        GridHelper.StyleButton(_restartW3SvcBtn, minWidth: 145);
        _restartW3SvcBtn.Enabled = _isAdmin;
        _restartW3SvcBtn.Click += async (_, _) => await RestartW3SvcAsync();
        var closeBtn = new Button { Text = "Close", DialogResult = DialogResult.Cancel };
        GridHelper.StylePrimaryButton(_applyBtn, minWidth: 185);
        var bottom = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, closeBtn, _applyBtn, _restartW3SvcBtn, _undoTlsBtn);

        layout.Controls.Add(intro, 0, 0);
        layout.Controls.Add(banner, 0, 1);
        layout.Controls.Add(_recommendedModern, 0, 2);
        layout.Controls.Add(_compatibility, 0, 3);
        layout.Controls.Add(_includeCis, 0, 4);
        layout.Controls.Add(_include47, 0, 5);
        layout.Controls.Add(bottom, 0, 6);

        Controls.Add(layout);
        CancelButton = closeBtn;

        InspectCurrentStatus();
    }

    private void InspectCurrentStatus()
    {
        var tlsChanges = TlsHardeningService.ModernProfile();
        var tlsMismatches = TlsHardeningService.Verify(tlsChanges, _registry);
        var cisItems = _cisService.Inspect();
        var cisPending = cisItems.Count(i => i.CanApply && i.Status == CisIisBenchmarkService.NotCompliant && i.Id != "4.7");

        var rebootNote = IisService.IsRebootPendingSinceSchannelChange()
            ? " A Windows reboot has not happened yet since the last SCHANNEL TLS change."
            : "";

        _statusLabel.Text =
            $"Current status: {tlsMismatches.Count} TLS setting(s) differ from Modern target; {cisPending} safe CIS IIS control(s) are not yet enabled.{rebootNote}" +
            (_isAdmin ? "" : " Restart as Administrator to apply.");
    }

    private async Task ApplyPresetAsync()
    {
        if (!_isAdmin)
        {
            MessageBox.Show(this, "Restart as Administrator first to apply server hardening settings.", "Administrator required",
                MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        var profile = _recommendedModern.Checked
            ? TlsHardeningService.ModernProfile()
            : TlsHardeningService.CompatibilityProfile();
        var profileLabel = _recommendedModern.Checked ? "Modern" : "Compatibility";

        if (MessageBox.Show(
                this,
                $"Apply '{profileLabel}' TLS encryption hardening" +
                (_includeCis.Checked ? " and safe CIS IIS 10 settings" : "") +
                " to this server now?\n\nBackups of SCHANNEL registry keys and applicationHost.config will be saved first. Restart IIS or Windows afterward for TLS changes to take effect.",
                "Apply Server Security Pack",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button2) != DialogResult.Yes)
        {
            return;
        }

        _applyBtn.Enabled = false;
        _statusLabel.Text = "Saving backups and applying security pack…";

        try
        {
            var (notes, allOk, savedTlsJson) = await Task.Run(() =>
            {
                var summary = new List<string>();
                Directory.CreateDirectory(_backupFolder);
                var tlsBackup = Path.Combine(_backupFolder, $"tls-preset-{DateTime.Now:yyyyMMdd-HHmmss}.json");
                var backupJson = TlsHardeningService.CreateBackup(profile, _registry);
                File.WriteAllText(tlsBackup, backupJson);

                var (applied, tlsError) = TlsHardeningService.Apply(profile, _registry);
                var ok = string.IsNullOrEmpty(tlsError);
                if (applied > 0)
                    IisService.RecordSchannelChange();
                summary.Add(ok
                    ? $"\u2713 Applied {applied} TLS settings ({profileLabel}; backup: {Path.GetFileName(tlsBackup)})."
                    : $"\u2715 TLS hardening error after {applied} items: {tlsError}");

                _journal("Server Security Pack (TLS)", profileLabel, summary[^1], ok, ok ? "Verified in registry." : tlsError);

                if (_includeCis.Checked)
                {
                    var items = _cisService.Inspect();
                    foreach (var item in items)
                    {
                        if (item.CanApply && item.Status == CisIisBenchmarkService.NotCompliant)
                            item.Selected = item.Id != "4.7" || _include47.Checked;
                    }

                    if (items.Any(i => i.Selected))
                    {
                        var cisResult = _cisService.Apply(items, _backupFolder);
                        ok &= cisResult.Ok;
                        summary.Add(cisResult.Ok
                            ? $"\u2713 Applied CIS IIS settings: {cisResult.Detail}"
                            : $"\u2715 CIS IIS settings not applied: {cisResult.Error}");
                        _journal("Server Security Pack (CIS)", "CIS IIS controls", cisResult.Ok ? cisResult.Detail : cisResult.Error, cisResult.Ok, "Preset run");
                    }
                    else
                    {
                        summary.Add("\u2713 Safe CIS IIS controls already match the target.");
                    }
                }

                return (summary, ok, backupJson);
            });

            if (IsDisposed) return;

            Changed = true;
            _lastTlsBackupJson = savedTlsJson;
            _undoTlsBtn.Enabled = !string.IsNullOrWhiteSpace(_lastTlsBackupJson);
            InspectCurrentStatus();
            MessageBox.Show(
                this,
                string.Join(Environment.NewLine + Environment.NewLine, notes),
                allOk ? "Server Security Pack applied" : "Completed with warnings",
                MessageBoxButtons.OK,
                allOk ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        }
        finally
        {
            if (!IsDisposed)
                _applyBtn.Enabled = _isAdmin;
        }
    }

    private void UndoLastTls()
    {
        if (string.IsNullOrWhiteSpace(_lastTlsBackupJson)) return;
        if (MessageBox.Show(this, "Put back the previous Windows TLS (SCHANNEL) registry values saved right before this change?",
                "Undo TLS change", MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
            return;

        var (restored, err) = TlsHardeningService.Restore(_lastTlsBackupJson, _registry);
        var ok = string.IsNullOrEmpty(err);
        _journal("Server Security Pack (TLS undo)", "SCHANNEL", ok ? $"Restored {restored} registry settings." : err, ok, "Quick undo.");
        MessageBox.Show(this, ok ? $"Restored {restored} TLS registry values. Restart IIS or Windows afterward." : err,
            ok ? "TLS restored" : "Restore failed", MessageBoxButtons.OK, ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        if (ok)
        {
            _lastTlsBackupJson = "";
            _undoTlsBtn.Enabled = false;
            InspectCurrentStatus();
        }
    }

    private async Task RestartW3SvcAsync()
    {
        if (!_isAdmin) return;
        if (MessageBox.Show(this, "Restart IIS Web Publishing Service (W3SVC) now? Active HTTP connections will briefly reset.",
                "Restart W3SVC", MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
            return;

        _restartW3SvcBtn.Enabled = false;
        _statusLabel.Text = "Restarting IIS service (W3SVC)…";
        try
        {
            var (ok, msg) = await Task.Run(IisService.RestartW3Svc);
            if (!IsDisposed)
            {
                _journal("Restart W3SVC", "IIS", msg, ok, "Triggered from Server Security Pack.");
                MessageBox.Show(this, msg, ok ? "IIS Restarted" : "Restart failed", MessageBoxButtons.OK, ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
                InspectCurrentStatus();
            }
        }
        finally
        {
            if (!IsDisposed)
                _restartW3SvcBtn.Enabled = _isAdmin;
        }
    }
}
