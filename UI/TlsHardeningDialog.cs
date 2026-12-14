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
            Text = "Profile:",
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
        var apply = new Button { Text = "Apply hardening…", Enabled = isAdministrator };
        apply.Click += (_, _) => ApplyHardening();
        var restore = new Button { Text = "Restore from backup…", Enabled = isAdministrator };
        restore.Click += (_, _) => RestoreBackup();
        var export = new Button { Text = "Export .reg…" };
        export.Click += (_, _) => ExportReg();

        var bottom = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, close, apply, restore, export);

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

        Text = $"TLS Hardening (SCHANNEL) — {ProfileName}";
        _state.Text = compatibility
            ? "Keeps TLS 1.0/1.1 for old clients, but turns off SSL 2.0/3.0, RC4, RC2, 3DES, DES, NULL and MD5, " +
              "and keeps TLS 1.2/1.3. It adds AES-CBC and static RSA suites so old clients can connect. " +
              "Overview still warns about TLS 1.0/1.1 while this profile is active. A backup is written before any change. " +
              "Apply and Restore need administrator rights. Restart IIS or Windows, then run Audit TLS / Ciphers."
            : "Turns off SSL 2.0/3.0, TLS 1.0/1.1, RC4, RC2, 3DES, DES, NULL and MD5, keeps TLS 1.2/1.3, " +
              "and sets a modern cipher suite order. This stops DROWN, POODLE, FREAK, Logjam and BEAST. " +
              "It changes the whole machine, not one site. A backup is written before any change. " +
              "Apply and Restore need administrator rights. Restart IIS or Windows, then run Audit TLS / Ciphers.";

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
            MessageBox.Show(this, "Relaunch MICRON as administrator to change SCHANNEL settings.",
                "Administrator rights needed", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        var answer = MessageBox.Show(
            this,
            $"Apply {ProfileName} to this machine?\n\nWrite {_changes.Count} SCHANNEL values. " +
            "A backup is written first. Restart IIS or Windows before the change takes full effect.",
            "Apply TLS hardening",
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
            MessageBox.Show(this, "The backup could not be written, so nothing was changed.\n\n" + ex.Message,
                "TLS hardening", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return;
        }

        var (applied, error) = TlsHardeningService.Apply(_changes, _store);
        if (error.Length > 0)
        {
            _journal("TLS hardening", $"SCHANNEL ({ProfileName})", $"Failed after {applied} value(s).", false, error);
            RefreshRows();
            MessageBox.Show(this, $"Stopped after {applied} value(s).\n\n{error}\n\nBackup: {backupPath}",
                "TLS hardening failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return;
        }

        var mismatches = TlsHardeningService.Verify(_changes, _store);
        RefreshRows();
        Changed = true;

        var verification = mismatches.Count == 0
            ? $"All {applied} values read back as written. Restart IIS or Windows, then run Audit TLS / Ciphers."
            : $"{mismatches.Count} value(s) did not read back as written: " +
              string.Join("; ", mismatches.Take(3).Select(m => m.Label)) + ".";

        _state.Text = verification;
        _journal("TLS hardening", $"SCHANNEL ({ProfileName})", $"{applied} SCHANNEL values written.", mismatches.Count == 0, verification);
        MessageBox.Show(this, $"{applied} values written.\n\n{verification}\n\nBackup: {backupPath}",
            "TLS hardening applied", MessageBoxButtons.OK,
            mismatches.Count == 0 ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
    }

    private void RestoreBackup()
    {
        using var open = new OpenFileDialog
        {
            Title = "Restore TLS settings from backup",
            Filter = "TLS hardening backup (*.json)|*.json|All files (*.*)|*.*"
        };
        if (open.ShowDialog(this) != DialogResult.OK) return;

        var answer = MessageBox.Show(
            this,
            "Put back the values in this backup?\n\n" + open.FileName,
            "Restore TLS settings",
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
            ? $"{restored} value(s) restored and read back as before. Restart IIS or Windows, then run Audit TLS / Ciphers."
            : $"{restored} value(s) restored, but {wrong.Count} did not read back: " +
              string.Join("; ", wrong.Take(3)) + ". Another policy may override them.";
        _state.Text = verification;
        _journal("TLS hardening restore", Path.GetFileName(open.FileName), $"{restored} values restored.",
            wrong.Count == 0, verification);
        MessageBox.Show(this, verification, "TLS settings restored", MessageBoxButtons.OK,
            wrong.Count == 0 ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
    }

    private void ExportReg()
    {
        using var save = new SaveFileDialog
        {
            Title = "Export TLS hardening as a .reg file",
            Filter = "Registry file (*.reg)|*.reg",
            FileName = $"tls-hardening-{Environment.MachineName}"
        };
        if (save.ShowDialog(this) != DialogResult.OK) return;

        try
        {
            File.WriteAllText(save.FileName, TlsHardeningService.ToRegFile(_changes), Encoding.Unicode);
            MessageBox.Show(this, $"Exported {_changes.Count} values to:\n{save.FileName}",
                "Registry file exported", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "Export failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private sealed class HardeningRow
    {
        [DisplayName("Setting")]
        public string Setting { get; init; } = "";

        [DisplayName("Current")]
        public string Current { get; init; } = "";

        [DisplayName("Target")]
        public string Target { get; init; } = "";

        [Browsable(false)]
        public bool Matches { get; init; }
    }
}
