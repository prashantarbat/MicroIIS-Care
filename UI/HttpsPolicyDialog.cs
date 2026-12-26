using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;

namespace MicronIISSSLManager.UI;

/// <summary>
/// Adds HSTS and a permanent HTTP-to-HTTPS redirect to one site's web.config. It shows the file
/// path and the text that would be written, takes a backup first, and reads both the backup and
/// the written file back.
/// </summary>
public sealed class HttpsPolicyDialog : Form
{
    private readonly HttpsPolicyService _service = new();
    private readonly string _siteName;
    private readonly string _wwwRoot;
    private readonly string _backupFolder;
    private readonly bool _isAdministrator;
    private readonly Action<string, string, string, bool, string> _journal;
    private readonly Label _state = new();
    private readonly CheckBox _hsts = new() { Text = "Add HSTS header", AutoSize = true, Checked = true };
    private readonly CheckBox _hstsPreload = new() { Text = "IncludeSubDomains + preload", AutoSize = true };
    private readonly CheckBox _redirect = new() { Text = "Redirect HTTP to HTTPS", AutoSize = true, Checked = true };
    private readonly CheckBox _allowAcmeChallenge = new()
    {
        Text = "Keep /.well-known/acme-challenge/ on HTTP (recommended for Let's Encrypt)",
        AutoSize = true,
        Checked = true
    };
    private readonly CheckBox _secHeaders = new()
    {
        Text = "Security headers (X-Content-Type-Options, X-Frame-Options, Referrer-Policy, CSP)",
        AutoSize = true
    };
    private readonly CheckBox _removeServerHeader = new() { Text = "Hide IIS Server header", AutoSize = true };
    private readonly CheckBox _secureCookies = new() { Text = "Secure cookies (HttpOnly + Secure)", AutoSize = true };
    private readonly CheckBox _canaryConfirm = new() { Text = "60s auto-undo canary timer", AutoSize = true };
    private readonly TextBox _preview = new()
    {
        Multiline = true,
        ReadOnly = true,
        ScrollBars = ScrollBars.Both,
        WordWrap = false,
        Dock = DockStyle.Fill,
        Font = new Font("Consolas", 9F),
        BackColor = Color.White
    };
    private readonly Button _apply = new() { Text = "Apply to web.config…" };
    private readonly Button _undoLast = new() { Text = "Undo This Change…", Enabled = false };
    private readonly Button _restartSite = new() { Text = "Restart Site / Pool…", Enabled = false };
    private WebConfigBackupRecord? _lastBackup;

    /// <summary>True when the web.config was written in this session.</summary>
    public bool Changed { get; private set; }

    public HttpsPolicyDialog(
        string siteName,
        string wwwRoot,
        bool isAdministrator,
        string backupFolder,
        Action<string, string, string, bool, string> journal)
    {
        _siteName = siteName;
        _wwwRoot = wwwRoot;
        _backupFolder = backupFolder;
        _isAdministrator = isAdministrator;
        _journal = journal;

        Text = $"HSTS and HTTPS Redirect — {siteName}";
        GridHelper.ApplyAppIcon(this);
        Width = 880;
        Height = 640;
        MinimumSize = new Size(640, 420);
        StartPosition = FormStartPosition.CenterParent;

        var banner = GridHelper.CreateBanner(_state, shaded: true);

        var options = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            WrapContents = true,
            Padding = new Padding(8, 6, 8, 4),
            BackColor = Color.White
        };
        _hsts.CheckedChanged += (_, _) =>
        {
            _hstsPreload.Enabled = _hsts.Checked;
            UpdatePreview();
        };
        _hstsPreload.CheckedChanged += (_, _) => UpdatePreview();
        _redirect.CheckedChanged += (_, _) =>
        {
            _allowAcmeChallenge.Enabled = _redirect.Checked;
            UpdatePreview();
        };
        _allowAcmeChallenge.CheckedChanged += (_, _) => UpdatePreview();
        _secHeaders.CheckedChanged += (_, _) => UpdatePreview();
        _removeServerHeader.CheckedChanged += (_, _) => UpdatePreview();
        _secureCookies.CheckedChanged += (_, _) => UpdatePreview();
        options.Controls.Add(new Label
        {
            Text = "Changes:",
            AutoSize = true,
            Margin = new Padding(0, 6, 8, 6)
        });
        options.Controls.Add(_hsts);
        options.Controls.Add(_hstsPreload);
        options.Controls.Add(_redirect);
        options.Controls.Add(_allowAcmeChallenge);
        options.Controls.Add(_secHeaders);
        options.Controls.Add(_removeServerHeader);
        options.Controls.Add(_secureCookies);
        options.Controls.Add(_canaryConfirm);

        var transport = HttpsPolicyService.ReadHttpTransportStatus();
        var transportBar = new Label
        {
            Text = $"Server HTTP Transport — {transport.Summary}",
            Dock = DockStyle.Top,
            AutoSize = true,
            Padding = new Padding(10, 4, 10, 4),
            ForeColor = Color.FromArgb(71, 85, 105),
            BackColor = Color.FromArgb(248, 250, 252)
        };

        var close = new Button { Text = "Close", DialogResult = DialogResult.Cancel };
        _apply.Enabled = isAdministrator;
        _apply.Click += (_, _) => ApplyChange();
        GridHelper.StyleDangerButton(_undoLast, minWidth: 155);
        _undoLast.Click += (_, _) => UndoLastChange();
        GridHelper.StyleButton(_restartSite, minWidth: 160);
        _restartSite.Click += async (_, _) => await RestartSiteAsync();
        var bottom = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, close, _apply, _restartSite, _undoLast);

        Controls.Add(_preview);
        Controls.Add(options);
        Controls.Add(transportBar);
        Controls.Add(banner);
        Controls.Add(bottom);
        CancelButton = close;

        UpdatePreview();
    }

    private HttpsPolicyOptions Options => new(
        _hsts.Checked,
        _redirect.Checked,
        _allowAcmeChallenge.Checked,
        _hstsPreload.Checked,
        _secHeaders.Checked,
        _removeServerHeader.Checked,
        _secureCookies.Checked);

    private void UpdatePreview()
    {
        var options = Options;
        if (!options.Any)
        {
            _state.Text = "Select HSTS, the HTTPS redirect, or both. Nothing is written until you apply.";
            _preview.Text = "";
            _apply.Enabled = false;
            return;
        }

        var preview = _service.Inspect(_siteName, _wwwRoot, options);
        _apply.Enabled = _isAdministrator && preview.Ok;
        _state.Text = preview.Ok ? preview.Summary : preview.Error;
        _preview.Text = preview.Ok
            ? preview.UpdatedText
            : "No preview. " + preview.Error;
    }

    private void ApplyChange()
    {
        if (!_isAdministrator)
        {
            MessageBox.Show(this, "Relaunch MICRON as administrator to change web.config.",
                "Administrator rights needed", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        var options = Options;
        var preview = _service.Inspect(_siteName, _wwwRoot, options);
        if (!preview.Ok)
        {
            MessageBox.Show(this, preview.Error, "Cannot apply", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        var changes = options is { AddHsts: true, AddRedirect: true }
            ? "HSTS and the HTTPS redirect"
            : options.AddHsts ? "HSTS" : "the HTTPS redirect";

        var answer = MessageBox.Show(
            this,
            $"Add {changes} to this file?\n\n{preview.WebConfigPath}\n\n" +
            "The current file is backed up and read back first. Restart the site or recycle its application pool afterwards.",
            "Apply to web.config",
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Question,
            MessageBoxDefaultButton.Button2);

        if (answer != DialogResult.Yes)
            return;

        var result = _service.Apply(preview, options, _backupFolder);

        _journal(
            "HSTS / HTTPS redirect",
            _siteName,
            result.Ok ? result.Detail : result.Error,
            result.Ok,
            result.Ok ? "web.config and its backup were read back after the write." : "Not applied.");

        if (!result.Ok)
        {
            MessageBox.Show(this, result.Error, "web.config not changed", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return;
        }

        Changed = true;
        _lastBackup = result.Backup;
        _undoLast.Enabled = _lastBackup is not null;
        _restartSite.Enabled = _isAdministrator;

        if (_canaryConfirm.Checked && _lastBackup is not null)
        {
            using var canary = new CanaryRollbackDialog(
                $"Updated web.config for '{_siteName}'. Test your website in a browser now.",
                () =>
                {
                    var restore = _service.Restore(_lastBackup);
                    _journal("HSTS / policy canary auto-undo", _siteName, restore.Ok ? restore.Detail : restore.Error, restore.Ok, "Automatic canary rollback.");
                    return Task.FromResult((restore.Ok, restore.Ok ? restore.Detail : restore.Error));
                });
            canary.ShowDialog(this);
            if (canary.RolledBack)
            {
                _lastBackup = null;
                _undoLast.Enabled = false;
                Changed = false;
                MessageBox.Show(this, canary.OutcomeMessage, "Canary auto-rollback completed", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                UpdatePreview();
                return;
            }
        }
        else
        {
            MessageBox.Show(this, result.Detail, "web.config updated", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        UpdatePreview();
    }

    private void UndoLastChange()
    {
        if (_lastBackup is null) return;
        if (MessageBox.Show(this, "Restore web.config to how it was right before this change?", "Undo change",
                MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
            return;

        var res = _service.Restore(_lastBackup);
        _journal("HSTS / HTTPS redirect undo", _siteName, res.Ok ? res.Detail : res.Error, res.Ok, "Quick undo from dialog.");
        MessageBox.Show(this, res.Ok ? res.Detail : res.Error, res.Ok ? "Restored" : "Restore failed",
            MessageBoxButtons.OK, res.Ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        if (res.Ok)
        {
            _lastBackup = null;
            _undoLast.Enabled = false;
            UpdatePreview();
        }
    }

    private async Task RestartSiteAsync()
    {
        if (!_isAdministrator) return;
        _restartSite.Enabled = false;
        try
        {
            var msg = await Task.Run(() => new IisService().RestartSite(0, _siteName));
            if (!IsDisposed)
                MessageBox.Show(this, msg, "Site restarted", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        catch (Exception ex)
        {
            if (!IsDisposed)
                MessageBox.Show(this, ex.Message, "Restart failed", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        finally
        {
            if (!IsDisposed)
                _restartSite.Enabled = _isAdministrator;
        }
    }
}
