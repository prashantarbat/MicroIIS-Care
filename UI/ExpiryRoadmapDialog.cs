using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.UI;

public sealed record ExpiryBucketSummary(
    string Label,
    int Count,
    Color AccentColor,
    string SitesPreview);

public sealed record ExpiryClusterAlert(
    DateTime WindowStart,
    DateTime WindowEnd,
    int Count,
    string Description);

public sealed record ExpiryRoadmapAnalysis(
    IReadOnlyList<ExpiryBucketSummary> Buckets,
    IReadOnlyList<ExpiryClusterAlert> Clusters);

/// <summary>
/// Visual 0–90+ day certificate expiry roadmap and synchronized renewal spike detector grouping
/// expiring bindings by urgency window and highlighting multi-site expiration clusters so
/// administrators can stagger pre-renewals before holiday freezes or maintenance windows.
/// </summary>
public sealed class ExpiryRoadmapDialog : Form
{
    public bool LaunchBatchRenewalRequested { get; private set; }

    public ExpiryRoadmapDialog(IReadOnlyList<RenewalRow> renewals, Action? onOpenBatchRenewal = null)
    {
        Text = "Visual Certificate Expiry Roadmap (30 / 60 / 90+ Days)";
        GridHelper.ApplyAppIcon(this);
        Width = 980;
        Height = 640;
        MinimumSize = new Size(740, 480);
        StartPosition = FormStartPosition.CenterParent;
        BackColor = Color.White;

        var header = GridHelper.CreatePageHeader(
            "Certificate expiry roadmap & cluster advisor",
            "Spots synchronized renewal spikes across all HTTPS websites and CCS files so you can stagger renewals early.");

        var analysis = Analyze(renewals, DateTime.Now.Date);
        var maxCount = Math.Max(1, analysis.Buckets.Max(b => b.Count));

        var timelinePanel = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            FlowDirection = FlowDirection.TopDown,
            WrapContents = false,
            Padding = new Padding(14, 8, 14, 8),
            BackColor = Color.White
        };

        foreach (var bucket in analysis.Buckets)
            timelinePanel.Controls.Add(CreateBucketRow(bucket, maxCount));

        if (analysis.Clusters.Count > 0)
        {
            var alertLbl = new Label
            {
                AutoSize = true,
                MaximumSize = new Size(920, 0),
                ForeColor = Color.FromArgb(146, 64, 14),
                Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
                Text = string.Join(Environment.NewLine, analysis.Clusters.Select(c => c.Description))
            };
            var alertBanner = GridHelper.CreateBanner(alertLbl, shaded: true);
            alertBanner.BackColor = Color.FromArgb(255, 251, 235);
            timelinePanel.Controls.Add(alertBanner);
        }

        var grid = new DataGridView { Dock = DockStyle.Fill };
        GridHelper.Configure(grid);
        var orderedRows = renewals
            .OrderBy(r => r.SortRank)
            .ThenBy(r => r.SortDays)
            .ThenBy(r => r.SiteName, StringComparer.OrdinalIgnoreCase)
            .ToList();
        GridHelper.Bind(grid, orderedRows);
        GridHelper.AttachRowTone<RenewalRow>(grid, r =>
            r.SortRank == 0 ? RowTone.Bad : r.SortRank is 1 or 2 ? RowTone.Warn : RowTone.Normal);

        var batchBtn = new Button { Text = "Open Batch Renewal Advisor…" };
        var closeBtn = new Button { Text = "Close", DialogResult = DialogResult.Cancel };
        GridHelper.StylePrimaryButton(batchBtn, minWidth: 215);
        GridHelper.StyleButton(closeBtn, minWidth: 92);
        batchBtn.Visible = onOpenBatchRenewal is not null;
        batchBtn.Click += (_, _) =>
        {
            LaunchBatchRenewalRequested = true;
            Close();
            onOpenBatchRenewal?.Invoke();
        };

        var bottom = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, closeBtn, batchBtn);

        Controls.Add(grid);
        Controls.Add(timelinePanel);
        Controls.Add(header);
        Controls.Add(bottom);
        CancelButton = closeBtn;
        GridHelper.ApplyAccessibilityIfEnabled(this);
    }

    private static Panel CreateBucketRow(ExpiryBucketSummary b, int maxCount)
    {
        var row = new TableLayoutPanel
        {
            Width = 910,
            Height = 32,
            ColumnCount = 4,
            RowCount = 1,
            Margin = new Padding(0, 2, 0, 4),
            BackColor = Color.White
        };
        row.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 130));
        row.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 48));
        row.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 260));
        row.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

        row.Controls.Add(new Label
        {
            Text = b.Label,
            AutoSize = true,
            Anchor = AnchorStyles.Left,
            Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
            ForeColor = Color.FromArgb(15, 23, 42)
        }, 0, 0);

        row.Controls.Add(new Label
        {
            Text = b.Count.ToString(),
            AutoSize = true,
            Anchor = AnchorStyles.Left,
            Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
            ForeColor = b.AccentColor
        }, 1, 0);

        var track = new Panel
        {
            Width = 248,
            Height = 16,
            Anchor = AnchorStyles.Left,
            BackColor = Color.FromArgb(241, 245, 249)
        };
        var fillWidth = b.Count == 0 ? 0 : Math.Max(10, (int)Math.Round(248.0 * b.Count / maxCount));
        if (fillWidth > 0)
        {
            track.Controls.Add(new Panel
            {
                Dock = DockStyle.Left,
                Width = fillWidth,
                BackColor = b.AccentColor
            });
        }
        row.Controls.Add(track, 2, 0);

        row.Controls.Add(new Label
        {
            Text = string.IsNullOrWhiteSpace(b.SitesPreview) ? "None" : b.SitesPreview,
            AutoEllipsis = true,
            Dock = DockStyle.Fill,
            TextAlign = ContentAlignment.MiddleLeft,
            ForeColor = Color.FromArgb(71, 85, 105)
        }, 3, 0);

        return row;
    }

    public static ExpiryRoadmapAnalysis Analyze(IReadOnlyList<RenewalRow> renewals, DateTime todayLocal)
    {
        var dated = renewals
            .Where(r => r.SortDays < int.MaxValue - 1000)
            .Select(r => (Row: r, ExpDate: todayLocal.Date.AddDays(r.SortDays)))
            .ToList();

        ExpiryBucketSummary MakeBucket(string label, Color color, Func<RenewalRow, bool> pred)
        {
            var hits = renewals.Where(pred).ToList();
            var preview = string.Join(", ", hits.Select(h => string.IsNullOrWhiteSpace(h.HostName) ? h.SiteName : h.HostName).Take(4));
            if (hits.Count > 4) preview += $" (+{hits.Count - 4} more)";
            return new ExpiryBucketSummary(label, hits.Count, color, preview);
        }

        List<ExpiryBucketSummary> buckets =
        [
            MakeBucket("Expired", Color.FromArgb(220, 38, 38), r => r.SortDays < 0),
            MakeBucket("0 – 7 Days", Color.FromArgb(234, 88, 12), r => r.SortDays is >= 0 and <= 7),
            MakeBucket("8 – 30 Days", Color.FromArgb(217, 119, 6), r => r.SortDays is >= 8 and <= 30),
            MakeBucket("31 – 60 Days", Color.FromArgb(37, 99, 235), r => r.SortDays is >= 31 and <= 60),
            MakeBucket("61 – 90 Days", Color.FromArgb(14, 116, 144), r => r.SortDays is >= 61 and <= 90),
            MakeBucket("90+ Days", Color.FromArgb(22, 163, 74), r => r.SortDays > 90 && r.SortDays < int.MaxValue - 1000)
        ];

        var clusters = new List<ExpiryClusterAlert>();
        var futureDated = dated.Where(x => x.Row.SortDays >= 0 && x.Row.SortDays <= 120).OrderBy(x => x.ExpDate).ToList();
        var visited = new HashSet<int>();
        for (var i = 0; i < futureDated.Count; i++)
        {
            if (visited.Contains(i)) continue;
            var start = futureDated[i].ExpDate;
            var end = start.AddDays(5);
            var groupIndices = Enumerable.Range(i, futureDated.Count - i)
                .TakeWhile(j => futureDated[j].ExpDate <= end)
                .ToList();

            if (groupIndices.Count >= 2)
            {
                foreach (var g in groupIndices) visited.Add(g);
                var names = string.Join(", ", groupIndices.Select(g => futureDated[g].Row.SiteName).Distinct().Take(4));
                clusters.Add(new ExpiryClusterAlert(
                    start,
                    futureDated[groupIndices[^1]].ExpDate,
                    groupIndices.Count,
                    $"SPIKE ALERT: {groupIndices.Count} certificates expire within a 5-day window ({start:yyyy-MM-dd} to {futureDated[groupIndices[^1]].ExpDate:yyyy-MM-dd}) — sites: {names}. Stagger renewals early to avoid simultaneous outages."));
            }
        }

        return new ExpiryRoadmapAnalysis(buckets, clusters);
    }
}
