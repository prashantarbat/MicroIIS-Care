using System.ComponentModel;
using System.Text;
using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;

namespace MicronIISSSLManager.UI;

/// <summary>
/// Shows the SCHANNEL values the modern profile writes, next to their current values, and applies
/// them after a backup. It changes the whole machine, so the dialog says so and asks first.
/// </summary>
public sealed class TlsHardeningDialog : Form
{
    private readonly IRegistryStore _store = new WindowsRegistryStore();
    private readonly DataGridView _grid = new();
    private readonly ComboBox _profile = new();
    private IReadOnlyList<TlsHardeningChange> _changes;
    private readonly Label _state = new();
    private readonly bool _isAdministrator;
    private readonly string _backupFolder;
    private readonly Action<string, string, string, bool, string> _journal;

    /// <summary>True when at least one value was written in this session.</summary>
    public bool Changed { get; private set; }

    public TlsHardeningDialog(bool isAdministrator, string backupFolder, Action<string, string, string, bool, string> journal)
    {
        _isAdministrator = isAdministrator;
        _backupFolder = backupFolder;
        _journal = journal;

        _changes = TlsHardeningService.ModernProfile();

        GridHelper.ApplyAppIcon(this);
        Width = 1040;
        Height = 660;
        MinimumSize = new Size(760, 460);
        StartPosition = FormStartPosition.CenterParent;

        var banner = GridHelper.CreateBanner(_state, shaded: true);

        var profileBar = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 2,
            Padding = new Padding(8, 6, 8, 2),
            BackColor = Color.White
        };
        profileBar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        profileBar.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        profileBar.Controls.Add(new Label
        {
            Text = "Safety level:",
            AutoSize = true,
            Anchor = AnchorStyles.Left,
            Margin = new Padding(0, 6, 8, 6)
        }, 0, 0);
        _profile.DropDownStyle = ComboBoxStyle.DropDownList;
        _profile.Width = 340;
        _profile.Anchor = AnchorStyles.Left;
        _profile.Items.AddRange([TlsHardeningService.ModernProfileName, TlsHardeningService.CompatibilityProfileName]);
        _profile.SelectedIndex = 0;
        _profile.SelectedIndexChanged += (_, _) => SelectProfile();
        profileBar.Controls.Add(_profile, 1, 0);

        GridHelper.Configure(_grid);
        GridHelper.AttachRowTone<HardeningRow>(_grid, row => row.Matches ? RowTone.Good : RowTone.Warn);

        var close = new Button { Text = "Close", DialogResult = DialogResult.Cancel };
        var apply = new Button { Text = "Apply these settings…", Enabled = isAdministrator };
        apply.Click += (_, _) => ApplyHardening();
        var restore = new Button { Text = "Put back from a backup…", Enabled = isAdministrator };
        restore.Click += (_, _) => RestoreBackup();
        var export = new Button { Text = "Save settings file (.reg)…" };
        export.Click += (_, _) => ExportReg();
        var restartW3Svc = new Button { Text = "Restart W3SVC…", Enabled = isAdministrator };
        restartW3Svc.Click += async (_, _) =>
        {
            if (MessageBox.Show(this, "Restart IIS Web Publishing Service (W3SVC) now?", "Restart W3SVC",
                    MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes)
                return;
            restartW3Svc.Enabled = false;
            var (ok, msg) = await Task.Run(IisService.RestartW3Svc);
            if (!IsDisposed)
            {
                restartW3Svc.Enabled = _isAdministrator;
                MessageBox.Show(this, msg, ok ? "W3SVC Restarted" : "Restart failed", MessageBoxButtons.OK, ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
            }
        };

        var bottom = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, close, apply, restore, restartW3Svc, export);
        GridHelper.StylePrimaryButton(apply, minWidth: 145);

        Controls.Add(_grid);
        Controls.Add(banner);
        Controls.Add(profileBar);
        Controls.Add(bottom);
        CancelButton = close;

        SelectProfile();
    }

    private string ProfileName => _profile.SelectedIndex == 1
        ? TlsHardeningService.CompatibilityProfileName
        : TlsHardeningService.ModernProfileName;

    private void SelectProfile()
    {
        var compatibility = _profile.SelectedIndex == 1;
        _changes = compatibility
            ? TlsHardeningService.CompatibilityProfile()
            : TlsHardeningService.ModernProfile();

        Text = $"TLS safety settings (whole computer) — {ProfileName}";
        _state.Text = compatibility
            ? "This level still lets older visitors connect. It turns off very old, unsafe methods (SSL 2.0/3.0, RC4, RC2, 3DES, DES, NULL and MD5) and keeps TLS 1.2 and 1.3. It also adds older safe methods so old browsers and apps can connect. Overview will still warn about TLS 1.0/1.1 while this level is on. MICRON saves a backup copy before any change. Applying or restoring needs administrator rights. Restart IIS or Windows, then run the check again."
            : "This level turns off old, unsafe methods (SSL 2.0/3.0, TLS 1.0/1.1, RC4, RC2, 3DES, DES, NULL and MD5), keeps TLS 1.2 and 1.3, and sets a safer order for cipher suites. This helps stop known attacks on old TLS. It changes the whole computer, not one website. MICRON saves a backup copy before any change. Applying or restoring needs administrator rights. Restart IIS or Windows, then run the check again.";

        if (IisService.IsRebootPendingSinceSchannelChange())
            _state.Text += " (Windows has not restarted yet since the last SCHANNEL TLS change.)";

        RefreshRows();
    }

    private void RefreshRows()
    {
        var rows = _changes.Select(change => new HardeningRow
        {
            Setting = change.Label,
            Current = TlsHardeningService.CurrentText(change, _store),
            Target = change.TargetText,
            Matches = TlsHardeningService.Matches(change, _store)
        }).ToList();

        GridHelper.Bind(_grid, rows);
    }

    private void ApplyHardening()
    {
        if (!_isAdministrator)
        {
            MessageBox.Show(this, "You need administrator rights to change these settings. Close MICRON, then start it again as administrator.",
                "Administrator rights needed", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        var answer = MessageBox.Show(
            this,
            $"Change SSL/TLS settings for this whole computer to '{ProfileName}'?\n\nMICRON will change {_changes.Count} settings. " +
            "It saves a backup copy first. Restart IIS or Windows before the change works fully.",
            "Change TLS settings",
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Warning,
            MessageBoxDefaultButton.Button2);
        if (answer != DialogResult.Yes) return;

        string backupPath;
        try
        {
            Directory.CreateDirectory(_backupFolder);
            backupPath = Path.Combine(_backupFolder, $"tls-hardening-{DateTime.Now:yyyyMMdd-HHmmss}.json");
            File.WriteAllText(backupPath, TlsHardeningService.CreateBackup(_changes, _store));
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, "MICRON could not save a backup copy, so it changed nothing.\n\n" + ex.Message,
                "TLS settings", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return;
        }

        var (applied, error) = TlsHardeningService.Apply(_changes, _store);
        if (applied > 0)
            IisService.RecordSchannelChange();
        if (error.Length > 0)
        {
            _journal("TLS hardening", $"SCHANNEL ({ProfileName})", $"Failed after {applied} value(s).", false, error);
            RefreshRows();
            MessageBox.Show(this, $"MICRON stopped after changing {applied} setting(s).\n\n{error}\n\nBackup copy: {backupPath}",
                "Could not finish", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return;
        }

        var mismatches = TlsHardeningService.Verify(_changes, _store);
        RefreshRows();
        Changed = true;

        var verification = mismatches.Count == 0
            ? $"MICRON checked all {applied} changed settings and they match. Restart IIS or Windows, then run the check again."
            : $"{mismatches.Count} setting(s) did not match after the change: " +
              string.Join("; ", mismatches.Take(3).Select(m => m.Label)) + ".";

        _state.Text = verification;
        _journal("TLS hardening", $"SCHANNEL ({ProfileName})", $"{applied} SCHANNEL values written.", mismatches.Count == 0, verification);
        MessageBox.Show(this, $"{applied} settings changed.\n\n{verification}\n\nBackup copy: {backupPath}",
            "TLS settings changed", MessageBoxButtons.OK,
            mismatches.Count == 0 ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
    }

    private void RestoreBackup()
    {
        using var open = new OpenFileDialog
        {
            Title = "Choose a TLS settings backup file",
            Filter = "TLS hardening backup (*.json)|*.json|All files (*.*)|*.*"
        };
        if (open.ShowDialog(this) != DialogResult.OK) return;

        var answer = MessageBox.Show(
            this,
            "Put back the TLS settings from this backup file?\n\n" + open.FileName,
            "Put back settings",
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Warning,
            MessageBoxDefaultButton.Button2);
        if (answer != DialogResult.Yes) return;

        var json = File.ReadAllText(open.FileName);
        var (restored, error) = TlsHardeningService.Restore(json, _store);
        RefreshRows();

        if (error.Length > 0)
        {
            _journal("TLS hardening restore", Path.GetFileName(open.FileName), "Restore failed.", false, error);
            MessageBox.Show(this, error, "Restore failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return;
        }

        Changed = true;
        var wrong = TlsHardeningService.VerifyBackup(json, _store);
        var verification = wrong.Count == 0
            ? $"MICRON put back {restored} setting(s) and checked them. Restart IIS or Windows, then run the check again."
            : $"MICRON put back {restored} setting(s), but {wrong.Count} did not match: " +
              string.Join("; ", wrong.Take(3)) + ". Another computer policy may override them.";
        _state.Text = verification;
        _journal("TLS hardening restore", Path.GetFileName(open.FileName), $"{restored} values restored.",
            wrong.Count == 0, verification);
        MessageBox.Show(this, verification, "TLS settings put back", MessageBoxButtons.OK,
            wrong.Count == 0 ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
    }

    private void ExportReg()
    {
        using var save = new SaveFileDialog
        {
            Title = "Save the TLS settings as a .reg file",
            Filter = "Registry file (*.reg)|*.reg",
            FileName = $"tls-hardening-{Environment.MachineName}"
        };
        if (save.ShowDialog(this) != DialogResult.OK) return;

        try
        {
            File.WriteAllText(save.FileName, TlsHardeningService.ToRegFile(_changes), Encoding.Unicode);
            MessageBox.Show(this, $"Saved {_changes.Count} settings to:\n{save.FileName}",
                "Settings file saved", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, "The settings file could not be saved. " + ex.Message, "Save failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private sealed class HardeningRow
    {
        [DisplayName("Setting")]
        public string Setting { get; init; } = "";

        [DisplayName("Current")]
        public string Current { get; init; } = "";

        [DisplayName("Wanted")]
        public string Target { get; init; } = "";

        [Browsable(false)]
        public bool Matches { get; init; }
    }
}
