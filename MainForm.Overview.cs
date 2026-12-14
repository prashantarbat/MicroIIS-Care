using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;
using MicronIISSSLManager.UI;

namespace MicronIISSSLManager;

public sealed partial class MainForm
{
    private readonly Label _dashboardHealth = new();
    private readonly Label _dashboardBindings = new();
    private readonly Label _dashboardFindings = new();
    private readonly Label _dashboardRenewals = new();
    private readonly Label _dashboardCertificates = new();
    private readonly Label _dashboardActivity = new();

    private readonly Panel _dashboardHealthBanner = new()
    {
        Dock = DockStyle.Top,
        AutoSize = true,
        AutoSizeMode = AutoSizeMode.GrowAndShrink,
        Padding = new Padding(12, 10, 12, 10),
        Margin = new Padding(4, 0, 4, 8),
        BackColor = Color.FromArgb(241, 245, 249),
        BorderStyle = BorderStyle.FixedSingle
    };
    private readonly Panel _dashboardHealthAccent = new()
    {
        Dock = DockStyle.Left,
        Width = 5,
        BackColor = Color.FromArgb(59, 130, 246)
    };
    private readonly Label _dashboardCcs = new();
    private readonly DataGridView _dashboardQueue = new();
    private readonly Label _dashboardQueueEmpty = new()
    {
        AutoSize = true,
        ForeColor = Color.FromArgb(22, 101, 52),
        Padding = new Padding(8, 10, 8, 10),
        Visible = false
    };

    private Control BuildHomeTab()
    {
        var scroll = new Panel { Dock = DockStyle.Fill, AutoScroll = true, BackColor = Color.White };
        var content = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1,
            Padding = new Padding(18),
            BackColor = Color.White
        };
        content.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        scroll.Resize += (_, _) => content.Width = Math.Max(scroll.ClientSize.Width - 20, 720);

        var title = new Label
        {
            Text = "IIS Certificate & TLS Command Center",
            UseMnemonic = false,
            AutoSize = true,
            Font = new Font("Segoe UI", 18f, FontStyle.Bold),
            ForeColor = Color.FromArgb(15, 23, 42),
            Margin = new Padding(4, 2, 4, 4)
        };
        var intro = new Label
        {
            Text = "Inspect IIS HTTPS bindings, Windows HTTP.sys SSL mappings, Central Certificate Store (CCS), and upcoming renewals from one place.",
            AutoSize = true,
            MaximumSize = new Size(1050, 0),
            ForeColor = Color.FromArgb(71, 85, 105),
            Margin = new Padding(4, 0, 4, 12)
        };

        _dashboardHealth.AutoSize = true;
        _dashboardHealth.Dock = DockStyle.Fill;
        _dashboardHealth.Padding = new Padding(10, 0, 0, 0);
        _dashboardHealth.Font = new Font("Segoe UI", 11.5f, FontStyle.Bold);
        _dashboardHealth.ForeColor = Color.FromArgb(15, 23, 42);
        _dashboardHealth.AccessibleName = "Server health summary";
        _dashboardHealth.Text = "Checking this server…";
        _dashboardHealthBanner.Controls.Add(_dashboardHealth);
        _dashboardHealthBanner.Controls.Add(_dashboardHealthAccent);

        var metrics = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            WrapContents = true,
            Margin = new Padding(0, 8, 0, 8),
            BackColor = Color.White
        };
        metrics.Controls.Add(CreateDashboardMetric("HTTPS bindings", _dashboardBindings, Color.FromArgb(37, 99, 235)));
        metrics.Controls.Add(CreateDashboardMetric("Findings to review", _dashboardFindings, Color.FromArgb(220, 38, 38)));
        metrics.Controls.Add(CreateDashboardMetric("Renewals coming due", _dashboardRenewals, Color.FromArgb(217, 119, 6)));
        metrics.Controls.Add(CreateDashboardMetric("Installed certificates", _dashboardCertificates, Color.FromArgb(15, 118, 110)));
        metrics.Controls.Add(CreateDashboardMetric("Central Store (CCS)", _dashboardCcs, Color.FromArgb(79, 70, 229)));

        var queueHeading = new Label
        {
            Text = "Priority attention queue (double-click any finding to jump or remediate)",
            AutoSize = true,
            Font = new Font("Segoe UI", 11f, FontStyle.Bold),
            ForeColor = Color.FromArgb(15, 23, 42),
            Margin = new Padding(4, 8, 4, 4)
        };

        _dashboardQueue.Height = 190;
        _dashboardQueue.Dock = DockStyle.Top;
        _dashboardQueue.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.DisplayedCells;
        GridHelper.ConfigureAppearance(_dashboardQueue);
        GridHelper.AttachRowTone<HealthFinding>(_dashboardQueue, f =>
            f.Severity.Equals("Critical", StringComparison.OrdinalIgnoreCase) ? RowTone.Bad
            : f.Severity.Equals("Warning", StringComparison.OrdinalIgnoreCase) ? RowTone.Warn
            : RowTone.Normal);
        _dashboardQueue.CellDoubleClick += (_, e) =>
        {
            if (e.RowIndex >= 0 && _dashboardQueue.Rows[e.RowIndex].DataBoundItem is HealthFinding finding)
                ExecuteFindingAction(finding, runRemediation: false);
        };
        var queueMenu = new ContextMenuStrip();
        queueMenu.Items.Add("Jump to affected item", null, (_, _) =>
        {
            if (_dashboardQueue.CurrentRow?.DataBoundItem is HealthFinding f)
                ExecuteFindingAction(f, runRemediation: false);
        });
        queueMenu.Items.Add("Launch recommended fix…", null, (_, _) =>
        {
            if (_dashboardQueue.CurrentRow?.DataBoundItem is HealthFinding f)
                ExecuteFindingAction(f, runRemediation: true);
        });
        _dashboardQueue.ContextMenuStrip = queueMenu;

        var queuePanel = new Panel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Margin = new Padding(4, 0, 4, 10)
        };
        queuePanel.Controls.Add(_dashboardQueue);
        queuePanel.Controls.Add(_dashboardQueueEmpty);

        var tasksHeading = new Label
        {
            Text = "Guided workflows",
            AutoSize = true,
            Font = new Font("Segoe UI", 11f, FontStyle.Bold),
            ForeColor = Color.FromArgb(15, 23, 42),
            Margin = new Padding(4, 8, 4, 4)
        };
        var workflows = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            WrapContents = true,
            Margin = new Padding(0, 4, 0, 8),
            BackColor = Color.White
        };
        workflows.Controls.Add(CreateDashboardWorkflow(
            "Install or replace a certificate",
            "1. Open a binding. 2. Choose a compatible certificate or import a PFX. 3. Review the backup and confirm. 4. Verify TLS.",
            "Open IIS bindings",
            () => _tabs.SelectedTab = _bindTab));
        workflows.Controls.Add(CreateDashboardWorkflow(
            "Renew a certificate",
            "1. Review what is due. 2. Check the staged PFX. 3. Preview the renewal plan. 4. Commit only after reviewing it.",
            "Open renewals",
            () => _tabs.SelectedTab = _renewalTab));
        workflows.Controls.Add(CreateDashboardWorkflow(
            "Troubleshoot a problem",
            "1. Review critical findings first. 2. Read the recommended next step. 3. Verify the affected binding after a change.",
            "Review findings",
            ShowHealthFindings));

        var quickLinksHeading = new Label
        {
            Text = "Quick actions",
            AutoSize = true,
            Font = new Font("Segoe UI", 10f, FontStyle.Bold),
            ForeColor = Color.FromArgb(71, 85, 105),
            Margin = new Padding(4, 8, 4, 4)
        };
        var tasks = GridHelper.CreateActionFlowBar(
            DockStyle.Top,
            FlowDirection.LeftToRight,
            MakeDashboardButton("Review findings", (_, _) => ShowHealthFindings()),
            MakeDashboardButton("Check server setup", (_, _) => RunReadinessCheck()),
            MakeDashboardButton("Open IIS bindings", (_, _) => _tabs.SelectedTab = _bindTab),
            MakeDashboardButton("Import certificate file", (_, _) => _import.PerformClick()),
            MakeDashboardButton("Review renewals", (_, _) => _tabs.SelectedTab = _renewalTab),
            MakeDashboardButton("View certificates", (_, _) => _tabs.SelectedTab = _certTab),
            MakeDashboardButton("Verify TLS now", (_, _) => VerifyTlsAll()));

        var activity = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            WrapContents = true,
            Margin = new Padding(4, 4, 4, 10)
        };
        _dashboardActivity.AutoSize = true;
        _dashboardActivity.MaximumSize = new Size(950, 0);
        _dashboardActivity.ForeColor = Color.FromArgb(71, 85, 105);
        _dashboardActivity.Text = "Waiting for the first server check…";
        _status.TextChanged += (_, _) => _dashboardActivity.Text = _status.Text;
        activity.Controls.Add(_dashboardActivity);

        content.RowCount = 10;
        for (var i = 0; i < 10; i++)
            content.RowStyles.Add(new RowStyle(SizeType.AutoSize));

        content.Controls.Add(title, 0, 0);
        content.Controls.Add(intro, 0, 1);
        content.Controls.Add(_dashboardHealthBanner, 0, 2);
        content.Controls.Add(metrics, 0, 3);
        content.Controls.Add(queueHeading, 0, 4);
        content.Controls.Add(queuePanel, 0, 5);
        content.Controls.Add(tasksHeading, 0, 6);
        content.Controls.Add(workflows, 0, 7);
        content.Controls.Add(quickLinksHeading, 0, 8);

        var footer = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1,
            RowCount = 3
        };
        footer.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        footer.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        footer.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        footer.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        footer.Controls.Add(tasks, 0, 0);
        footer.Controls.Add(new Label
        {
            Text = "Review the plan before applying a change. MICRON creates backups where applicable and asks for Administrator access only when needed. Tip: press Ctrl+F on any grid tab to filter.",
            AutoSize = true,
            MaximumSize = new Size(1050, 0),
            ForeColor = Color.FromArgb(71, 85, 105),
            Margin = new Padding(4, 8, 4, 6)
        }, 0, 1);
        footer.Controls.Add(activity, 0, 2);
        content.Controls.Add(footer, 0, 9);

        scroll.Controls.Add(content);
        return scroll;
    }

    private void UpdateDashboard()
    {
        _dashboardBindings.Text = !_hasCompletedDiscovery ? "Checking…"
            : _iisDiscoveryAvailable ? _bindingRows.Count.ToString("N0")
            : "Not available";

        var activeFindings = _detailedFindings.Where(f => !f.SuppressionActive).ToList();
        var criticalCount = activeFindings.Count(f => f.Severity.Equals("Critical", StringComparison.OrdinalIgnoreCase));
        var warningCount = activeFindings.Count(f => f.Severity.Equals("Warning", StringComparison.OrdinalIgnoreCase));
        _dashboardFindings.Text = !_hasCompletedDiscovery ? "Checking…"
            : _iisDiscoveryAvailable && _httpSysLatest.Succeeded ? $"{criticalCount:N0} critical, {warningCount:N0} warn"
            : activeFindings.Count > 0 ? $"{activeFindings.Count:N0} (incomplete)"
            : "Check incomplete";

        var dueRenewals = _renewalRows.Count(r => r.SortRank is 0 or 1);
        _dashboardRenewals.Text = !_hasCompletedDiscovery ? "Checking…"
            : _iisDiscoveryAvailable ? dueRenewals.ToString("N0")
            : "Not available";

        var expiredCertificates = _certRows.Count(c => c.IsExpired);
        _dashboardCertificates.Text = !_hasCompletedDiscovery ? "Checking…"
            : _certificateInventoryAvailable ? $"{_certRows.Count:N0} ({expiredCertificates:N0} expired)"
            : "Not available";

        _dashboardCcs.Text = !_hasCompletedDiscovery ? "Checking…"
            : _ccsLatest.Availability switch
            {
                CcsAvailability.Enabled => $"Enabled ({_ccsFileRows.Count} PFX)",
                CcsAvailability.Disabled => "Disabled",
                CcsAvailability.IisUnavailable => "IIS unavailable",
                _ => _ccsLatest.Availability.ToString()
            };

        if (!_hasCompletedDiscovery || _refreshing)
        {
            SetHealthBanner("Checking IIS and certificate health…", Color.FromArgb(15, 23, 42), Color.FromArgb(241, 245, 249), Color.FromArgb(59, 130, 246));
        }
        else if (_iisInstallationStatus == IisInstallationStatus.NotInstalled)
        {
            SetHealthBanner("IIS is not installed. Install the IIS Web Server role to manage website bindings.", Color.FromArgb(153, 27, 27), Color.FromArgb(254, 242, 242), Color.FromArgb(220, 38, 38));
        }
        else if (!_iisDiscoveryAvailable || !_certificateInventoryAvailable)
        {
            SetHealthBanner("Some server data could not be checked. Run the setup check or relaunch as Administrator.", Color.FromArgb(153, 27, 27), Color.FromArgb(254, 242, 242), Color.FromArgb(220, 38, 38));
        }
        else if (!_httpSysLatest.Succeeded)
        {
            SetHealthBanner("Partially checked — Windows SSL mappings could not be read. Run the setup check for details.", Color.FromArgb(146, 64, 14), Color.FromArgb(255, 251, 235), Color.FromArgb(217, 119, 6));
        }
        else if (criticalCount > 0)
        {
            SetHealthBanner($"Action needed — {criticalCount:N0} critical issue(s) found.", Color.FromArgb(153, 27, 27), Color.FromArgb(254, 242, 242), Color.FromArgb(220, 38, 38));
        }
        else if (warningCount > 0)
        {
            SetHealthBanner($"Review recommended — {warningCount:N0} item(s) need attention.", Color.FromArgb(146, 64, 14), Color.FromArgb(255, 251, 235), Color.FromArgb(217, 119, 6));
        }
        else
        {
            SetHealthBanner("Healthy — no urgent issues found. Review upcoming renewals and verify TLS as needed.", Color.FromArgb(22, 101, 52), Color.FromArgb(236, 253, 245), Color.FromArgb(22, 163, 74));
        }

        // The queue is for work, not for inventory notes: Info rows stay in Findings only.
        var priority = _detailedFindings
            .Where(f => !f.SuppressionActive && !f.Severity.Equals("Info", StringComparison.OrdinalIgnoreCase))
            .OrderBy(f => f.Severity.Equals("Critical", StringComparison.OrdinalIgnoreCase) ? 0 : 1)
            .ThenBy(f => f.Category, StringComparer.OrdinalIgnoreCase)
            .Take(25)
            .ToList();

        GridHelper.Bind(_dashboardQueue, priority);
        _dashboardQueue.Visible = priority.Count > 0;
        _dashboardQueueEmpty.Visible = _hasCompletedDiscovery && priority.Count == 0;
        _dashboardQueueEmpty.Text = !_iisDiscoveryAvailable
            ? "Discovery has not completed with IIS access yet. Click Refresh IIS or Relaunch as Administrator."
            : _detailedFindings.Count > 0
                ? $"No critical or warning findings. {_detailedFindings.Count} informational item(s) are in Findings (F8)."
                : "No findings in the priority queue — all inspected bindings and mappings look healthy.";
    }

    private void SetHealthBanner(string text, Color fore, Color back, Color accent)
    {
        _dashboardHealth.Text = text;
        _dashboardHealth.ForeColor = fore;
        _dashboardHealthBanner.BackColor = back;
        _dashboardHealthAccent.BackColor = accent;
    }

    private static Control CreateDashboardMetric(string title, Label value, Color accent)
    {
        var card = new Panel
        {
            Width = 186,
            Height = 82,
            Margin = new Padding(4, 4, 8, 8),
            Padding = new Padding(0),
            BackColor = Color.FromArgb(248, 250, 252),
            BorderStyle = BorderStyle.FixedSingle
        };
        var stripe = new Panel
        {
            Dock = DockStyle.Left,
            Width = 4,
            BackColor = accent
        };
        var inner = new Panel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(12, 10, 10, 10)
        };
        var heading = new Label
        {
            Text = title,
            Dock = DockStyle.Top,
            AutoSize = true,
            AccessibleName = title,
            ForeColor = Color.FromArgb(71, 85, 105)
        };
        value.AccessibleName = title + " summary";
        value.Dock = DockStyle.Bottom;
        value.AutoSize = true;
        value.Font = new Font("Segoe UI", 12f, FontStyle.Bold);
        value.ForeColor = Color.FromArgb(15, 23, 42);
        inner.Controls.Add(value);
        inner.Controls.Add(heading);
        card.Controls.Add(inner);
        card.Controls.Add(stripe);
        return card;
    }

    private static Button MakeDashboardButton(string text, EventHandler onClick)
    {
        var button = new Button { Text = text };
        button.AccessibleName = text;
        button.AccessibleDescription = $"Open the {text.ToLowerInvariant()} workflow.";
        button.Click += onClick;
        GridHelper.StyleButton(button, minWidth: 145);
        return button;
    }

    private static Control CreateDashboardWorkflow(string title, string steps, string buttonText, Action action)
    {
        var card = new TableLayoutPanel
        {
            Width = 310,
            Height = 175,
            Margin = new Padding(4, 4, 8, 8),
            Padding = new Padding(12),
            BackColor = Color.FromArgb(248, 250, 252),
            CellBorderStyle = TableLayoutPanelCellBorderStyle.Single,
            ColumnCount = 1,
            RowCount = 3
        };
        card.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        card.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        card.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        card.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        card.Controls.Add(new Label
        {
            Text = title,
            AutoSize = true,
            Font = new Font("Segoe UI", 10f, FontStyle.Bold),
            ForeColor = Color.FromArgb(15, 23, 42),
            Margin = new Padding(2, 2, 2, 8)
        }, 0, 0);
        card.Controls.Add(new Label
        {
            Text = steps,
            AutoSize = true,
            MaximumSize = new Size(280, 0),
            ForeColor = Color.FromArgb(71, 85, 105),
            Margin = new Padding(2, 0, 2, 8)
        }, 0, 1);
        var button = MakeDashboardButton(buttonText, (_, _) => action());
        button.Anchor = AnchorStyles.Left;
        card.Controls.Add(button, 0, 2);
        return card;
    }
}
