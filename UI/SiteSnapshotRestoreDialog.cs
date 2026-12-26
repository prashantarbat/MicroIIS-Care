using MicronIISSSLManager.Services;

namespace MicronIISSSLManager.UI;

/// <summary>
/// Beginner-friendly guided restore/clone wizard for packages exported by
/// <see cref="SiteSnapshotService"/>: verifies SHA-256 checksums, extracts content safely,
/// optionally imports bundled encrypted PFX certificates, and provisions the IIS AppPool + bindings.
/// </summary>
public sealed class SiteSnapshotRestoreDialog : Form
{
    private readonly BackupService _backup;
    private readonly bool _isAdmin;
    private readonly TextBox _zipBox = new() { ReadOnly = true, PlaceholderText = "Choose a MICRO website snapshot (.zip)…" };
    private readonly TextBox _siteNameBox = new() { PlaceholderText = "Website name in IIS" };
    private readonly TextBox _physPathBox = new() { PlaceholderText = @"Destination folder (e.g. C:\inetpub\MyRestoredSite)" };
    private readonly TextBox _pfxPasswordBox = new() { UseSystemPasswordChar = true, PlaceholderText = "Password used when snapshot PFX certificates were exported (if any)" };
    private readonly CheckBox _overwriteBox = new() { Text = "Overwrite existing files in destination folder", Checked = true, AutoSize = true };
    private readonly Label _manifestSummary = new() { AutoSize = true, MaximumSize = new Size(700, 0), ForeColor = Color.FromArgb(51, 65, 85) };
    private readonly Button _restoreBtn = new() { Text = "Restore && Clone Website…" };
    private readonly Button _closeBtn = new() { Text = "Close", DialogResult = DialogResult.Cancel };

    public bool Restored { get; private set; }

    public SiteSnapshotRestoreDialog(BackupService backup, bool isAdministrator)
    {
        _backup = backup;
        _isAdmin = isAdministrator;

        Text = "Restore / Clone Website Snapshot (.zip)";
        GridHelper.ApplyAppIcon(this);
        Width = 780;
        Height = 470;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        StartPosition = FormStartPosition.CenterParent;
        BackColor = Color.White;

        var header = GridHelper.CreatePageHeader(
            "Restore or clone website from snapshot",
            "Verifies SHA-256 file hashes cleanly, unpacks site content + web.config, imports bundled PFX certificates, and provisions IIS.");

        var browseZip = new Button { Text = "Choose .zip…" };
        var browseDir = new Button { Text = "Browse…" };
        GridHelper.StyleButton(browseZip, minWidth: 112);
        GridHelper.StyleButton(browseDir, minWidth: 96);
        browseZip.Click += (_, _) => PickZip();
        browseDir.Click += (_, _) =>
        {
            using var fbd = new FolderBrowserDialog { Description = "Choose destination physical folder for the restored website" };
            if (fbd.ShowDialog(this) == DialogResult.OK)
                _physPathBox.Text = fbd.SelectedPath;
        };

        var grid = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            ColumnCount = 3,
            Padding = new Padding(14)
        };
        grid.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 165));
        grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        grid.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

        _zipBox.Dock = DockStyle.Fill;
        _siteNameBox.Dock = DockStyle.Fill;
        _physPathBox.Dock = DockStyle.Fill;
        _pfxPasswordBox.Dock = DockStyle.Fill;

        grid.Controls.Add(new Label { Text = "Snapshot archive:", AutoSize = true, Anchor = AnchorStyles.Left }, 0, 0);
        grid.Controls.Add(_zipBox, 1, 0);
        grid.Controls.Add(browseZip, 2, 0);

        grid.Controls.Add(new Label { Text = "Target IIS site name:", AutoSize = true, Anchor = AnchorStyles.Left }, 0, 1);
        grid.Controls.Add(_siteNameBox, 1, 1);

        grid.Controls.Add(new Label { Text = "Destination folder:", AutoSize = true, Anchor = AnchorStyles.Left }, 0, 2);
        grid.Controls.Add(_physPathBox, 1, 2);
        grid.Controls.Add(browseDir, 2, 2);

        grid.Controls.Add(new Label { Text = "PFX unlock password:", AutoSize = true, Anchor = AnchorStyles.Left }, 0, 3);
        grid.Controls.Add(_pfxPasswordBox, 1, 3);

        grid.Controls.Add(_overwriteBox, 1, 4);
        grid.SetColumnSpan(_overwriteBox, 2);

        _manifestSummary.Text = "Select a snapshot .zip archive to preview site settings, bindings, and SHA-256 inventory.";
        var banner = GridHelper.CreateBanner(_manifestSummary, shaded: true);

        GridHelper.StylePrimaryButton(_restoreBtn, minWidth: 205);
        GridHelper.StyleButton(_closeBtn, minWidth: 92);
        _restoreBtn.Enabled = false;
        _restoreBtn.Click += async (_, _) => await RunRestoreAsync();

        var bottom = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, _restoreBtn, _closeBtn);

        Controls.Add(grid);
        Controls.Add(banner);
        Controls.Add(header);
        Controls.Add(bottom);
        CancelButton = _closeBtn;
        GridHelper.ApplyAccessibilityIfEnabled(this);
    }

    private void PickZip()
    {
        using var ofd = new OpenFileDialog
        {
            Title = "Choose MICRO website snapshot (.zip)",
            Filter = "Website Snapshot (*.zip)|*.zip"
        };
        if (ofd.ShowDialog(this) != DialogResult.OK) return;

        var inspect = SiteSnapshotService.InspectPackage(ofd.FileName);
        if (!inspect.Ok || inspect.Spec is null)
        {
            MessageBox.Show(this, inspect.Error, "Invalid snapshot", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        _zipBox.Text = ofd.FileName;
        _siteNameBox.Text = inspect.Spec.SiteName;
        _physPathBox.Text = inspect.Spec.PhysicalPath;
        _manifestSummary.Text =
            $"Source: {inspect.Spec.MachineName}  |  Site: {inspect.Spec.SiteName}  |  AppPool: {inspect.Spec.AppPoolName}  |  " +
            $"Bindings: {inspect.Spec.Bindings.Count}  |  Content files: {inspect.ContentFileCount}  |  Bundled PFXs: {inspect.BundledPfxNames.Count}";
        _restoreBtn.Enabled = _isAdmin;
        if (!_isAdmin)
            _manifestSummary.Text += "  (Click 'Unlock Admin Mode' first to provision IIS)";
    }

    private async Task RunRestoreAsync()
    {
        if (!_isAdmin)
        {
            MessageBox.Show(this, "Restart as Administrator to provision IIS websites and import certificates.", "Admin required", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        _restoreBtn.Enabled = false;
        _closeBtn.Enabled = false;
        try
        {
            var zip = _zipBox.Text.Trim();
            var site = _siteNameBox.Text.Trim();
            var phys = _physPathBox.Text.Trim();
            var pwd = _pfxPasswordBox.Text;
            var overwrite = _overwriteBox.Checked;

            var res = await Task.Run(() =>
                SiteSnapshotService.RestoreAndProvisionIis(zip, site, phys, pwd, overwrite, _backup));

            if (IsDisposed) return;

            MessageBox.Show(
                this,
                res.Ok ? res.Summary : res.Error,
                res.Ok ? "Website restored cleanly" : "Restore failed",
                MessageBoxButtons.OK,
                res.Ok ? MessageBoxIcon.Information : MessageBoxIcon.Error);

            if (res.Ok)
            {
                Restored = true;
                DialogResult = DialogResult.OK;
                Close();
            }
        }
        finally
        {
            if (!IsDisposed)
            {
                _restoreBtn.Enabled = _isAdmin;
                _closeBtn.Enabled = true;
            }
        }
    }
}
