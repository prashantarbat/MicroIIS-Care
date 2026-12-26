using System.Diagnostics;
using System.Text;
using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;

namespace MicronIISSSLManager.UI;

/// <summary>
/// Shows the result of the IIS security patch check in plain words, lets an administrator
/// export the list as CSV, install matching or forced Windows security updates via Windows Update
/// Agent COM (pure C#), or install a downloaded offline .msu package.
/// </summary>
public sealed class IisPatchCheckDialog : Form
{
    private readonly IisPatchService _service;
    private readonly WindowsUpdatePatchInstaller _installer = new();
    private readonly Label _headline = new();
    private readonly Label _advice = new();
    private readonly Label _windows = new();
    private readonly Label _source = new();
    private readonly Label _detail = new();
    private readonly DataGridView _grid = new();
    private readonly Panel _banner = new();
    private readonly Button _checkAgain = new() { Text = "Check again" };
    private readonly Button _installPatches = new() { Text = "Install / Force Patches… \u25BE" };
    private readonly Button _cancelInstall = new() { Text = "Cancel update", Visible = false };
    private readonly ProgressBar _progressBar = new() { Style = ProgressBarStyle.Marquee, MarqueeAnimationSpeed = 24, Height = 12, Dock = DockStyle.Top, Visible = false };
    private readonly Button _exportCsv = new() { Text = "Export CSV…" };
    private readonly System.Windows.Forms.Timer _elapsedTimer = new() { Interval = 1000 };
    private DateTimeOffset _installStartedUtc;
    private string _latestProgressText = "";
    private bool _latestProgressHasTime;
    private IisPatchCheckResult _result;
    private bool _checking;
    private bool _installing;
    private CancellationTokenSource? _installCts;

    public IisPatchCheckDialog(IisPatchService service, IisPatchCheckResult result)
    {
        _service = service;
        _result = result;

        Text = "IIS security patch check";
        GridHelper.ApplyAppIcon(this);
        Width = 1120;
        Height = 720;
        MinimumSize = new Size(820, 520);
        StartPosition = FormStartPosition.CenterParent;
        BackColor = Color.White;

        var header = GridHelper.CreatePageHeader(
            "IIS security check",
            "Checks this computer for the newest known IIS problems, lets you export the list as CSV, and installs or forces Windows security patches without PowerShell.");

        _headline.AutoSize = true;
        _headline.Font = new Font("Segoe UI", 11.5f, FontStyle.Bold);
        _headline.Margin = new Padding(0, 0, 0, 4);
        _advice.AutoSize = true;
        _advice.Margin = new Padding(0, 0, 0, 4);
        _windows.AutoSize = true;
        _windows.ForeColor = Color.FromArgb(71, 85, 105);
        _windows.Margin = Padding.Empty;
        _source.AutoSize = true;
        _source.ForeColor = Color.FromArgb(100, 116, 139);
        _source.Margin = new Padding(0, 3, 0, 0);

        var textPanel = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1,
            RowCount = 4,
            Margin = Padding.Empty
        };
        textPanel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        textPanel.Controls.Add(_headline, 0, 0);
        textPanel.Controls.Add(_advice, 0, 1);
        textPanel.Controls.Add(_windows, 0, 2);
        textPanel.Controls.Add(_source, 0, 3);

        _banner.Dock = DockStyle.Top;
        _banner.AutoSize = true;
        _banner.AutoSizeMode = AutoSizeMode.GrowAndShrink;
        _banner.Padding = new Padding(12, 10, 12, 10);
        _banner.Controls.Add(textPanel);

        GridHelper.Configure(_grid);
        _grid.DefaultCellStyle.WrapMode = DataGridViewTriState.True;
        _grid.ColumnHeadersDefaultCellStyle.WrapMode = DataGridViewTriState.True;
        _grid.AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.AllCells;
        _grid.SelectionChanged += (_, _) => ShowDetail();
        GridHelper.AttachRowTone<IisPatchVulnerability>(_grid, item => item.State switch
        {
            IisPatchState.Patched => RowTone.Good,
            IisPatchState.MissingPatch => RowTone.Bad,
            IisPatchState.NoFixListed => RowTone.Warn,
            _ => RowTone.Normal
        });

        _detail.AutoSize = true;
        _detail.ForeColor = Color.FromArgb(71, 85, 105);
        _detail.Margin = new Padding(0, 3, 0, 3);
        var detailPanel = new TableLayoutPanel
        {
            Dock = DockStyle.Bottom,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1,
            RowCount = 1,
            Padding = new Padding(10, 4, 10, 4),
            BackColor = Color.White
        };
        detailPanel.Controls.Add(_detail, 0, 0);

        var installMenu = new ContextMenuStrip();
        installMenu.Items.Add("Install Missing IIS Fixes (Windows Update)", null, async (_, _) => await RunPatchInstallAsync(forceAllSecurity: false));
        installMenu.Items.Add("Force Install ALL Pending Windows Security Updates", null, async (_, _) => await RunPatchInstallAsync(forceAllSecurity: true));
        installMenu.Items.Add(new ToolStripSeparator());
        installMenu.Items.Add("Install Offline Update File (.msu)…", null, async (_, _) => await InstallOfflineMsuAsync());
        installMenu.Items.Add("Scan & Install Matching .msu Folder (Air-Gapped)…", null, async (_, _) => await InstallMsuFolderAsync());
        installMenu.Items.Add("View Recent Windows Update History…", null, (_, _) => ShowUpdateHistory());
        installMenu.Items.Add("Open Microsoft Update Catalog for Missing KBs…", null, (_, _) => OpenUpdateCatalog());
        installMenu.Items.Add(new ToolStripSeparator());
        installMenu.Items.Add("Export Offline Feed (.json) for Air-Gapped Servers…", null, (_, _) => ExportOfflineFeed());
        installMenu.Items.Add("Import Offline Feed (.json)…", null, (_, _) => ImportOfflineFeed());

        var openUpdate = new Button { Text = "Open Windows Update" };
        var copy = new Button { Text = "Copy result" };
        var close = new Button { Text = "Close", DialogResult = DialogResult.Cancel };
        _checkAgain.Click += async (_, _) => await ReloadOnlineAsync();
        _installPatches.Click += (_, _) => installMenu.Show(_installPatches, new Point(0, _installPatches.Height));
        _cancelInstall.Click += (_, _) =>
        {
            _cancelInstall.Enabled = false;
            _source.Text = "Cancelling update operation…";
            _installCts?.Cancel();
        };
        _exportCsv.Click += (_, _) => ExportPatchesCsv();
        openUpdate.Click += (_, _) => OpenWindowsUpdate();
        copy.Click += (_, _) => CopyResult();
        _elapsedTimer.Tick += (_, _) => UpdateElapsedTick();
        Disposed += (_, _) =>
        {
            _elapsedTimer.Stop();
            _elapsedTimer.Dispose();
            _installCts?.Cancel();
            _installCts?.Dispose();
            installMenu.Dispose();
        };

        var bottom = GridHelper.CreateActionFlowBar(
            DockStyle.Bottom,
            FlowDirection.RightToLeft,
            close,
            _installPatches,
            _cancelInstall,
            openUpdate,
            _exportCsv,
            copy,
            _checkAgain);

        GridHelper.StylePrimaryButton(_installPatches, minWidth: 215);
        _installPatches.MinimumSize = new Size(215, 34);
        GridHelper.StyleDangerButton(_cancelInstall, minWidth: 120);
        _cancelInstall.MinimumSize = new Size(120, 34);
        GridHelper.StyleButton(_exportCsv, minWidth: 115);
        GridHelper.StyleButton(openUpdate, minWidth: 165);

        Controls.Add(_grid);
        Controls.Add(_progressBar);
        Controls.Add(_banner);
        Controls.Add(header);
        Controls.Add(detailPanel);
        Controls.Add(bottom);
        CancelButton = close;

        Resize += (_, _) => FitBannerText();
        ShowResult();
    }

    private void SetBusy(bool busy)
    {
        _checkAgain.Enabled = !busy;
        _installPatches.Enabled = !busy;
        _exportCsv.Enabled = !busy;
        _progressBar.Visible = busy;
        if (!busy)
        {
            _elapsedTimer.Stop();
            _progressBar.Style = ProgressBarStyle.Marquee;
            _progressBar.Value = 0;
        }
        else if (_installing)
        {
            _installStartedUtc = DateTimeOffset.UtcNow;
            _latestProgressText = "";
            _latestProgressHasTime = false;
            _elapsedTimer.Start();
        }
        _cancelInstall.Visible = _installing;
        _cancelInstall.Enabled = _installing;
    }

    private void UpdateElapsedTick()
    {
        if (!_installing || IsDisposed || _latestProgressHasTime)
            return;
        var elapsed = DateTimeOffset.UtcNow - _installStartedUtc;
        var baseText = string.IsNullOrWhiteSpace(_latestProgressText) ? "Working on Windows Update…" : _latestProgressText;
        _source.Text = $"{baseText} ({elapsed:mm\\:ss} elapsed — server updates can take 10–25 min)";
    }

    private bool ConfirmWhenRestartPending()
    {
        if (!_result.RestartPending)
            return true;

        return MessageBox.Show(
            this,
            "Windows says a restart is already waiting from an earlier update.\n\n" +
            "Starting another Windows Update before rebooting often hangs at 0%–20% or takes much longer than normal.\n\n" +
            "Recommended: restart this server first, then run IIS security check again.\n\n" +
            "Continue installing anyway?",
            "Restart already pending on Windows",
            MessageBoxButtons.YesNo,
            MessageBoxIcon.Warning,
            MessageBoxDefaultButton.Button2) == DialogResult.Yes;
    }

    private async Task ReloadOnlineAsync()
    {
        if (_checking || _installing) return;
        _checking = true;
        SetBusy(true);
        try
        {
            _source.Text = "Checking Microsoft's latest list…";
            await _service.RefreshOnlineAsync();
            if (IsDisposed) return;
            _result = _service.Check();
            ShowResult();
        }
        catch (Exception ex) when (!IsDisposed && ex is not OperationCanceledException)
        {
            MessageBox.Show(this, $"Could not refresh IIS patch list: {ex.Message}", "Refresh failed", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        finally
        {
            _checking = false;
            if (!IsDisposed) SetBusy(false);
        }
    }

    private async Task RunPatchInstallAsync(bool forceAllSecurity)
    {
        if (_checking || _installing) return;

        if (!ConfirmWhenRestartPending())
            return;

        var targetKbs = WindowsUpdatePatchInstaller.ExtractTargetKbs(_result);
        var modeText = forceAllSecurity
            ? "Scan Windows Update and FORCE INSTALL all pending Security & Critical updates for this server?"
            : targetKbs.Count > 0
                ? $"Scan Windows Update and install missing IIS security update(s) ({string.Join(", ", targetKbs)})?"
                : "No missing KB numbers were flagged individually, so scanning Windows Update will check for any matching IIS fixes. Continue?";

        if (MessageBox.Show(
                this,
                modeText + Environment.NewLine + Environment.NewLine +
                "MicroIIS-Care uses the Windows Update Agent directly in C# (no PowerShell). Installing updates may take several minutes and may require a Windows restart afterward.",
                forceAllSecurity ? "Force install security updates" : "Install IIS security patches",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button2) != DialogResult.Yes)
        {
            return;
        }

        _installing = true;
        _installCts?.Dispose();
        _installCts = new CancellationTokenSource();
        SetBusy(true);
        var progress = new Progress<PatchInstallProgress>(p =>
        {
            if (IsDisposed) return;
            _latestProgressText = p.Message;
            _latestProgressHasTime = p.Message.Contains("elapsed", StringComparison.OrdinalIgnoreCase);
            _source.Text = p.Message;
            if (p.IsDeterminate && p.Percent is { } pct)
            {
                _progressBar.Style = ProgressBarStyle.Blocks;
                _progressBar.Maximum = 100;
                _progressBar.Value = Math.Clamp(pct, 0, 100);
            }
            else
            {
                _progressBar.Style = ProgressBarStyle.Marquee;
            }
        });

        try
        {
            var outcome = await _installer.ScanAndInstallAsync(targetKbs, forceAllSecurity, progress, _installCts.Token);
            if (IsDisposed) return;

            _result = _service.Check();
            ShowResult();

            if (!outcome.Ok)
            {
                MessageBox.Show(this, outcome.Error, "Patch install failed", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            var detailText = outcome.InstalledTitles.Count > 0
                ? $"{outcome.Summary}{Environment.NewLine}{Environment.NewLine}Installed updates:{Environment.NewLine}• {string.Join(Environment.NewLine + "• ", outcome.InstalledTitles)}"
                : outcome.Summary;
            MessageBox.Show(this, detailText, "Windows Update check complete", MessageBoxButtons.OK, MessageBoxIcon.Information);

            if (outcome.NeedsRestart)
                PromptRestartAfterPatch();
        }
        catch (Exception ex) when (!IsDisposed && ex is not OperationCanceledException)
        {
            MessageBox.Show(this, ex.Message, "Patch install failed", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        finally
        {
            _installing = false;
            if (!IsDisposed) SetBusy(false);
        }
    }

    private void OpenUpdateCatalog()
    {
        var kbs = WindowsUpdatePatchInstaller.ExtractTargetKbs(_result);
        var url = WindowsUpdatePatchInstaller.BuildCatalogSearchUrl(kbs);
        try
        {
            Process.Start(new ProcessStartInfo(url) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, $"Open this URL to download the .msu update:\n{url}\n\n({ex.Message})", "Microsoft Update Catalog", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
    }

    private async Task InstallOfflineMsuAsync()
    {
        if (_checking || _installing) return;

        if (!ConfirmWhenRestartPending())
            return;

        using var ofd = new OpenFileDialog
        {
            Title = "Choose downloaded Windows Update package (.msu)",
            Filter = "Windows Update Package (*.msu)|*.msu"
        };
        if (ofd.ShowDialog(this) != DialogResult.OK)
            return;

        if (MessageBox.Show(
                this,
                $"Install offline update package silently now?{Environment.NewLine}{Environment.NewLine}" +
                $"File: {ofd.FileName}{Environment.NewLine}{Environment.NewLine}" +
                "This runs wusa.exe /quiet /norestart and may require a server restart to take effect.",
                "Install offline .msu package",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button2) != DialogResult.Yes)
        {
            return;
        }

        _installing = true;
        _installCts?.Dispose();
        _installCts = new CancellationTokenSource();
        SetBusy(true);
        _source.Text = $"Installing {Path.GetFileName(ofd.FileName)}…";

        try
        {
            var outcome = await _installer.InstallOfflineMsuAsync(ofd.FileName, _installCts.Token);
            if (IsDisposed) return;

            _result = _service.Check();
            ShowResult();

            MessageBox.Show(
                this,
                outcome.Summary,
                outcome.Ok ? "Offline update result" : "Offline update failed",
                MessageBoxButtons.OK,
                outcome.Ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);

            if (outcome.Ok && outcome.NeedsRestart)
                PromptRestartAfterPatch();
        }
        catch (Exception ex) when (!IsDisposed && ex is not OperationCanceledException)
        {
            MessageBox.Show(this, ex.Message, "Offline update failed", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        finally
        {
            _installing = false;
            if (!IsDisposed) SetBusy(false);
        }
    }

    private async Task InstallMsuFolderAsync()
    {
        if (_checking || _installing) return;

        if (!ConfirmWhenRestartPending())
            return;

        using var fbd = new FolderBrowserDialog
        {
            Description = "Choose a local or shared folder containing downloaded Windows Update (.msu) packages"
        };
        if (fbd.ShowDialog(this) != DialogResult.OK)
            return;

        var targetKbs = WindowsUpdatePatchInstaller.ExtractTargetKbs(_result);
        var files = WindowsUpdatePatchInstaller.FindMatchingMsuFiles(fbd.SelectedPath, targetKbs, fallbackToAllIfNoKbMatch: true);
        if (files.Count == 0)
        {
            MessageBox.Show(this, $"No .msu files were found in:\n{fbd.SelectedPath}", "No .msu files found", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        var previewList = string.Join(Environment.NewLine, files.Take(10).Select(f => "• " + Path.GetFileName(f)));
        if (files.Count > 10)
            previewList += $"{Environment.NewLine}… (+{files.Count - 10} more)";

        if (MessageBox.Show(
                this,
                $"Install {files.Count} offline .msu package(s) from:\n{fbd.SelectedPath}\n\n{previewList}\n\nMicroIIS-Care runs wusa.exe /quiet /norestart sequentially for each file.",
                "Batch install .msu folder",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button2) != DialogResult.Yes)
        {
            return;
        }

        _installing = true;
        _installCts?.Dispose();
        _installCts = new CancellationTokenSource();
        SetBusy(true);
        var progress = new Progress<string>(msg => { if (!IsDisposed) _source.Text = msg; });

        try
        {
            var outcome = await _installer.InstallMsuBatchAsync(files, progress, _installCts.Token);
            if (IsDisposed) return;

            _result = _service.Check();
            ShowResult();
            MessageBox.Show(this, outcome.Summary, outcome.Ok ? "Batch .msu install finished" : "Batch .msu install had issues",
                MessageBoxButtons.OK, outcome.Ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);

            if (outcome.NeedsRestart)
                PromptRestartAfterPatch();
        }
        catch (Exception ex) when (!IsDisposed && ex is not OperationCanceledException)
        {
            MessageBox.Show(this, ex.Message, "Batch .msu install failed", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        finally
        {
            _installing = false;
            if (!IsDisposed) SetBusy(false);
        }
    }

    private void ShowUpdateHistory()
    {
        var entries = _installer.GetUpdateHistory(30);
        var sb = new StringBuilder();
        sb.AppendLine($"Recent Windows Update History on {Environment.MachineName} ({entries.Count} entries):");
        sb.AppendLine();
        if (entries.Count == 0)
        {
            sb.AppendLine("No Windows Update history entries were returned.");
        }
        else
        {
            foreach (var e in entries)
            {
                sb.AppendLine($"[{e.DateLocal:yyyy-MM-dd HH:mm}] {e.Operation} — {e.Result} ({e.HResultHex})");
                sb.AppendLine($"  {e.Title}");
                if (!string.IsNullOrWhiteSpace(e.SupportUrl))
                    sb.AppendLine($"  {e.SupportUrl}");
            }
        }

        using var dlg = new TextReportDialog(
            "Windows Update Install History",
            $"Recent Windows Update History on {Environment.MachineName} ({entries.Count} entries)",
            sb.ToString());
        dlg.ShowDialog(this);
    }

    private void PromptRestartAfterPatch()
    {
        if (MessageBox.Show(
                this,
                "Windows requires a full computer restart before these IIS security fixes take effect.\n\n" +
                "Schedule a restart in 60 seconds now? (Choose No to restart manually later.)",
                "Restart required to finish updates",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question,
                MessageBoxDefaultButton.Button2) != DialogResult.Yes)
        {
            return;
        }

        try
        {
            var shutdown = Path.Combine(Environment.SystemDirectory, "shutdown.exe");
            var psi = new ProcessStartInfo(shutdown)
            {
                UseShellExecute = false,
                CreateNoWindow = true
            };
            psi.ArgumentList.Add("/r");
            psi.ArgumentList.Add("/t");
            psi.ArgumentList.Add("60");
            psi.ArgumentList.Add("/c");
            psi.ArgumentList.Add("MicroIIS-Care scheduled restart to finish Windows IIS security patches.");
            Process.Start(psi);
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException)
        {
            MessageBox.Show(this, $"Could not schedule restart: {ex.Message}", "Restart", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }

    private void ExportOfflineFeed()
    {
        using var sfd = new SaveFileDialog
        {
            Title = "Save MSRC offline patch feed (.json)",
            Filter = "JSON Feed (*.json)|*.json",
            FileName = $"iis-patch-feed-{DateTime.Now:yyyyMMdd}.json"
        };
        if (sfd.ShowDialog(this) != DialogResult.OK) return;

        try
        {
            var path = _service.ExportFeed(sfd.FileName);
            MessageBox.Show(this, $"Saved offline Microsoft patch feed to:\n{path}", "Offline feed saved", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        catch (Exception ex) when (ex is InvalidOperationException or IOException or UnauthorizedAccessException)
        {
            MessageBox.Show(this, ex.Message, "Could not export feed", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }

    private void ImportOfflineFeed()
    {
        if (!ConfirmWhenRestartPending())
            return;

        using var ofd = new OpenFileDialog
        {
            Title = "Load MSRC offline patch feed (.json)",
            Filter = "JSON Feed (*.json)|*.json"
        };
        if (ofd.ShowDialog(this) != DialogResult.OK) return;

        try
        {
            var count = _service.ImportFeed(ofd.FileName);
            _result = _service.Check();
            ShowResult();
            MessageBox.Show(this, $"Loaded {count} advisory item(s) and re-checked this server.", "Offline feed loaded", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or System.Text.Json.JsonException or UnauthorizedAccessException)
        {
            MessageBox.Show(this, ex.Message, "Could not import feed", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }

    private void ExportPatchesCsv()
    {
        using var sfd = new SaveFileDialog
        {
            Title = "Save IIS security patches list as CSV",
            Filter = "CSV file (*.csv)|*.csv",
            FileName = $"IIS-Security-Patches-{Environment.MachineName}-{DateTime.Now:yyyyMMdd-HHmm}.csv"
        };
        if (sfd.ShowDialog(this) != DialogResult.OK)
            return;

        try
        {
            ReportExportService.ExportIisPatchesCsv(sfd.FileName, _result);
            MessageBox.Show(this, $"Exported {_result.Items.Count} patch row(s) to:\n{sfd.FileName}",
                "CSV export complete", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            MessageBox.Show(this, $"Could not save CSV file: {ex.Message}", "Export failed",
                MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private void ShowResult()
    {
        _headline.Text = _result.Headline;
        _advice.Text = _result.Advice;
        _windows.Text = ComputerLine();
        _source.Text = _result.SourceText;

        _banner.BackColor = _result.NeedsPatch
            ? Color.FromArgb(254, 242, 242)
            : _result.NeedsRestart || _result.NoFixCount > 0
                ? Color.FromArgb(255, 251, 235)
                : _result.IisInstalled
                    ? Color.FromArgb(236, 253, 245)
                    : Color.FromArgb(248, 250, 252);

        GridHelper.Bind(_grid, _result.Items);
        _grid.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;
        foreach (DataGridViewColumn column in _grid.Columns)
        {
            column.AutoSizeMode = DataGridViewAutoSizeColumnMode.Fill;
            column.DefaultCellStyle.WrapMode = DataGridViewTriState.True;
            column.FillWeight = column.DataPropertyName switch
            {
                nameof(IisPatchVulnerability.Cve) => 19f,
                nameof(IisPatchVulnerability.CvssDisplay) => 13f,
                nameof(IisPatchVulnerability.Title) => 23f,
                nameof(IisPatchVulnerability.WhatItDoes) => 22f,
                nameof(IisPatchVulnerability.Exploited) => 15f,
                nameof(IisPatchVulnerability.StatusText) => 11f,
                nameof(IisPatchVulnerability.FixText) => 27f,
                _ => 10f
            };
        }
        _grid.AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.AllCells;

        FitBannerText();
        ShowDetail();
    }

    private void FitBannerText()
    {
        var width = Math.Max(300, ClientSize.Width - 60);
        _headline.MaximumSize = new Size(width, 0);
        _advice.MaximumSize = new Size(width, 0);
        _windows.MaximumSize = new Size(width, 0);
        _source.MaximumSize = new Size(width, 0);
        _detail.MaximumSize = new Size(Math.Max(260, ClientSize.Width - 40), 0);
    }

    private string ComputerLine()
    {
        var line = $"This computer: {_result.WindowsText}. IIS: {(_result.IisInstalled ? "installed" : "not installed")}.";
        if (_result.RestartPending)
            line += " Windows says a restart is still waiting.";
        if (WindowsUpdatePatchInstaller.IsWsusManaged())
            line += " (WSUS managed — use Update Catalog if KBs are not yet approved.)";
        return line;
    }

    private void ShowDetail()
    {
        if (_grid.CurrentRow?.DataBoundItem is IisPatchVulnerability item)
        {
            var vector = string.IsNullOrWhiteSpace(item.CvssVector) ? "" : $" [{item.CvssVector}]";
            _detail.Text = $"{item.Cve} • CVSS {item.CvssDisplay}{vector} • {item.Detail}";
        }
        else
        {
            _detail.Text = "Select a row to see the CVE, CVSS score, and technical details.";
        }
    }

    private void OpenWindowsUpdate()
    {
        try
        {
            Process.Start(new ProcessStartInfo("ms-settings:windowsupdate") { UseShellExecute = true });
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception)
        {
            MessageBox.Show(this,
                "Windows Update could not open. Open Start, then Settings, then Windows Update.",
                "Windows Update", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
    }

    private void CopyResult()
    {
        var text = new StringBuilder();
        text.AppendLine("IIS security check");
        text.AppendLine(_result.Headline);
        text.AppendLine(_result.Advice);
        text.AppendLine(ComputerLine());
        text.AppendLine(_result.SourceText);
        text.AppendLine();
        foreach (var item in _result.Items)
        {
            text.AppendLine($"{item.Cve} | CVSS: {item.CvssDisplay} — {item.Title}");
            if (!string.IsNullOrWhiteSpace(item.CvssVector))
                text.AppendLine($"  Vector: {item.CvssVector}");
            text.AppendLine($"  Used by attackers? {item.Exploited}");
            text.AppendLine($"  Your server: {item.StatusText}");
            text.AppendLine($"  What to do: {item.FixText}");
            text.AppendLine($"  Detail: {item.Detail}");
            text.AppendLine();
        }
        text.AppendLine("This check covers IIS, HTTP.sys and ASP.NET on this computer. It does not scan websites or look for break-ins.");

        try
        {
            Clipboard.SetText(text.ToString());
            MessageBox.Show(this, "The result was copied. Paste it into an email or a ticket.",
                "Result copied", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        catch (Exception ex) when (ex is System.Runtime.InteropServices.ExternalException or System.Threading.ThreadStateException)
        {
            MessageBox.Show(this, "The result could not be copied. Try again in a moment.",
                "Copy failed", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }
}
