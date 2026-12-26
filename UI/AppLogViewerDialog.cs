using MicronIISSSLManager.Services;

namespace MicronIISSSLManager.UI;

/// <summary>
/// Built-in viewer for MicroIIS-Care daily application/crash logs so operators never need to
/// hunt for <c>%ProgramData%\MICRON\IIS-SSL-Manager\logs</c> manually.
/// </summary>
public sealed class AppLogViewerDialog : Form
{
    private readonly ComboBox _filePicker = new() { DropDownStyle = ComboBoxStyle.DropDownList, Width = 320 };
    private readonly TextBox _logBox = new()
    {
        Dock = DockStyle.Fill,
        Multiline = true,
        ReadOnly = true,
        ScrollBars = ScrollBars.Both,
        WordWrap = false,
        Font = new Font("Consolas", 9.5f),
        BackColor = SystemColors.Window
    };
    private readonly Label _pathLabel = new() { AutoSize = true, ForeColor = Color.FromArgb(71, 85, 105) };

    public AppLogViewerDialog()
    {
        Text = "Application Error & Startup Logs";
        GridHelper.ApplyAppIcon(this);
        Width = 900;
        Height = 600;
        MinimumSize = new Size(640, 420);
        StartPosition = FormStartPosition.CenterParent;
        BackColor = Color.White;

        var header = GridHelper.CreatePageHeader(
            "Application error & startup logs",
            $"Read daily diagnostic logs stored locally by {AppInfo.ProductName} without browsing hidden system folders.");

        var refreshBtn = new Button { Text = "Refresh" };
        var copyBtn = new Button { Text = "Copy Log" };
        var pruneBtn = new Button { Text = "Clear Old Logs (>14d)" };
        var closeBtn = new Button { Text = "Close", DialogResult = DialogResult.Cancel };

        GridHelper.StyleButton(refreshBtn, minWidth: 90);
        GridHelper.StyleButton(copyBtn, minWidth: 100);
        GridHelper.StyleButton(pruneBtn, minWidth: 165);
        GridHelper.StyleButton(closeBtn, minWidth: 90);

        refreshBtn.Click += (_, _) => LoadLogFiles();
        copyBtn.Click += (_, _) =>
        {
            if (_logBox.Text.Length > 0)
            {
                Clipboard.SetText(_logBox.Text);
                copyBtn.Text = "Copied";
            }
        };
        pruneBtn.Click += (_, _) =>
        {
            AppLog.Prune(14);
            LoadLogFiles();
            MessageBox.Show(this, "Removed log files older than 14 days.", "Logs cleaned", MessageBoxButtons.OK, MessageBoxIcon.Information);
        };

        _filePicker.SelectedIndexChanged += (_, _) => LoadSelectedLog();

        var topBar = GridHelper.CreateActionFlowBar(
            DockStyle.Top,
            FlowDirection.LeftToRight,
            new Label { Text = "Log file:", AutoSize = true, Margin = new Padding(0, 8, 6, 0) },
            _filePicker,
            refreshBtn,
            _pathLabel);

        var bottomBar = GridHelper.CreateActionFlowBar(
            DockStyle.Bottom,
            FlowDirection.RightToLeft,
            closeBtn,
            copyBtn,
            pruneBtn);

        Controls.Add(_logBox);
        Controls.Add(topBar);
        Controls.Add(header);
        Controls.Add(bottomBar);
        CancelButton = closeBtn;

        LoadLogFiles();
        GridHelper.ApplyAccessibilityIfEnabled(this);
    }

    private void LoadLogFiles()
    {
        _filePicker.Items.Clear();
        _pathLabel.Text = AppLog.Folder;

        if (!Directory.Exists(AppLog.Folder))
        {
            _logBox.Text = $"No application error logs have been written yet.\r\n\r\nLog folder: {AppLog.Folder}";
            return;
        }

        var files = Directory.EnumerateFiles(AppLog.Folder, "app-*.log")
            .OrderByDescending(f => f, StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (files.Count == 0)
        {
            _logBox.Text = $"No daily log files found in:\r\n{AppLog.Folder}\r\n\r\nThat means no unhandled errors have occurred cleanly.";
            return;
        }

        foreach (var file in files)
            _filePicker.Items.Add(file);
        _filePicker.SelectedIndex = 0;
    }

    private void LoadSelectedLog()
    {
        if (_filePicker.SelectedItem is not string path || !File.Exists(path))
        {
            _logBox.Text = "";
            return;
        }

        try
        {
            _logBox.Text = File.ReadAllText(path);
        }
        catch (Exception ex)
        {
            _logBox.Text = $"Could not read {path}: {ex.Message}";
        }
    }
}
