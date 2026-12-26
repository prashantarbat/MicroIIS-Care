using System.ComponentModel;
using System.Reflection;
using System.Text;
using MicronIISSSLManager.Services;

namespace MicronIISSSLManager.UI;

public enum RowTone
{
    Normal = 0,
    Good = 1,
    Warn = 2,
    Bad = 3
}

/// <summary>
/// BindingList supporting single-column ascending/descending sort so every DataGridView
/// in the app supports column-header click sorting out of the box.
/// </summary>
public sealed class SortableBindingList<T> : BindingList<T>
{
    private bool _isSorted;
    private PropertyDescriptor? _sortProperty;
    private ListSortDirection _sortDirection = ListSortDirection.Ascending;

    public SortableBindingList(IEnumerable<T> items) : base(items.ToList()) { }

    protected override bool SupportsSortingCore => true;
    protected override bool IsSortedCore => _isSorted;
    protected override PropertyDescriptor? SortPropertyCore => _sortProperty;
    protected override ListSortDirection SortDirectionCore => _sortDirection;

    protected override void ApplySortCore(PropertyDescriptor prop, ListSortDirection direction)
    {
        if (Items is not List<T> list)
            return;

        list.Sort((x, y) =>
        {
            var left = prop.GetValue(x);
            var right = prop.GetValue(y);
            var cmp = CompareValues(left, right);
            return direction == ListSortDirection.Ascending ? cmp : -cmp;
        });

        _sortProperty = prop;
        _sortDirection = direction;
        _isSorted = true;
        OnListChanged(new ListChangedEventArgs(ListChangedType.Reset, -1));
    }

    protected override void RemoveSortCore()
    {
        _isSorted = false;
        _sortProperty = null;
    }

    private static int CompareValues(object? left, object? right)
    {
        if (ReferenceEquals(left, right)) return 0;
        if (left is null) return -1;
        if (right is null) return 1;

        if (left is string ls && right is string rs)
            return StringComparer.OrdinalIgnoreCase.Compare(ls, rs);

        if (left is IComparable lc && left.GetType() == right.GetType())
            return lc.CompareTo(right);

        return StringComparer.OrdinalIgnoreCase.Compare(left.ToString(), right.ToString());
    }
}

/// <summary>Shared DataGridView, button, icon, and DPI-safe bar helpers.</summary>
public static class GridHelper
{
    private static readonly Lazy<Icon?> CachedAppIcon = new(() =>
    {
        try
        {
            using var stream = typeof(GridHelper).Assembly.GetManifestResourceStream("MicronIISSSLManager.app.ico");
            if (stream is not null)
                return new Icon(stream);

            var exe = Environment.ProcessPath;
            if (!string.IsNullOrWhiteSpace(exe) && File.Exists(exe))
                return Icon.ExtractAssociatedIcon(exe);
        }
        catch
        {
            // Ignore icon load failures and let Windows use default
        }
        return null;
    });

    public static void ApplyAppIcon(Form form)
    {
        if (CachedAppIcon.Value is { } icon)
            form.Icon = icon;
    }

    public static Icon? GetAppIcon(Size preferredSize)
    {
        try
        {
            using var stream = typeof(GridHelper).Assembly.GetManifestResourceStream("MicronIISSSLManager.app.ico");
            if (stream is not null)
                return new Icon(stream, preferredSize);
        }
        catch { }
        return CachedAppIcon.Value;
    }
    private static readonly Color GoodBack = Color.FromArgb(236, 253, 245);
    private static readonly Color WarnBack = Color.FromArgb(255, 251, 235);
    private static readonly Color BadBack = Color.FromArgb(254, 242, 242);
    public static readonly Color BarBack = Color.FromArgb(245, 247, 250);
    public static readonly Color SidebarBack = Color.FromArgb(248, 250, 252);
    public static readonly Color PrimaryAccent = Color.FromArgb(29, 78, 216);
    public static readonly Color PrimaryHover = Color.FromArgb(30, 64, 175);
    public static readonly Color DangerAccent = Color.FromArgb(185, 28, 28);
    public static readonly Color WarnAccent = Color.FromArgb(180, 83, 9);
    public static readonly Color SuccessAccent = Color.FromArgb(21, 128, 61);
    private static readonly Color GridBorder = Color.FromArgb(226, 232, 240);
    private static readonly Color HeaderBack = Color.FromArgb(241, 245, 249);
    private static readonly Color HeaderFore = Color.FromArgb(15, 23, 42);
    private static readonly Color MutedFore = Color.FromArgb(71, 85, 105);
    private static readonly Color SelectionBack = Color.FromArgb(219, 234, 254);

    public static bool HighContrastLargeMode { get; set; }

    public static void ApplyAccessibilityIfEnabled(Control root)
    {
        if (!HighContrastLargeMode)
            return;

        ApplyAccessibilityTree(root);
    }

    private static void ApplyAccessibilityTree(Control ctrl)
    {
        if (ctrl.Font is { } f && f.Size < 12.5f)
            ctrl.Font = new Font(f.FontFamily, Math.Min(f.Size + 1.5f, 14.5f), f.Style);

        if (ctrl is Button btn)
        {
            if (btn.BackColor == Color.White || btn.BackColor == SystemColors.Control)
            {
                btn.ForeColor = Color.Black;
                btn.FlatAppearance.BorderColor = Color.Black;
            }
        }
        else if (ctrl is DataGridView grid)
        {
            grid.ColumnHeadersDefaultCellStyle.Font = new Font(grid.Font, FontStyle.Bold);
            grid.DefaultCellStyle.ForeColor = Color.Black;
            grid.RowTemplate.Height = Math.Max(grid.RowTemplate.Height, 30);
        }

        foreach (Control child in ctrl.Controls)
            ApplyAccessibilityTree(child);
    }

    public static void StyleButton(Button btn, int minWidth = 88)
    {
        btn.AutoSize = true;
        btn.AutoSizeMode = AutoSizeMode.GrowAndShrink;
        btn.MinimumSize = new Size(minWidth, 32);
        btn.Padding = new Padding(10, 4, 10, 4);
        btn.Margin = new Padding(4, 2, 4, 2);
        btn.FlatStyle = FlatStyle.Flat;
        btn.FlatAppearance.BorderColor = Color.FromArgb(203, 213, 225);
        btn.FlatAppearance.BorderSize = 1;
        btn.FlatAppearance.MouseOverBackColor = Color.FromArgb(241, 245, 249);
        btn.BackColor = Color.White;
        btn.ForeColor = HeaderFore;
        btn.Cursor = Cursors.Hand;
    }

    public static void StylePrimaryButton(Button btn, int minWidth = 104)
    {
        StyleButton(btn, minWidth);
        btn.BackColor = PrimaryAccent;
        btn.ForeColor = Color.White;
        btn.Font = new Font(SystemFonts.DefaultFont, FontStyle.Bold);
        btn.FlatAppearance.BorderColor = PrimaryAccent;
        btn.FlatAppearance.MouseOverBackColor = PrimaryHover;
    }

    public static void StyleDangerButton(Button btn, int minWidth = 96)
    {
        StyleButton(btn, minWidth);
        btn.BackColor = Color.FromArgb(254, 242, 242);
        btn.ForeColor = DangerAccent;
        btn.FlatAppearance.BorderColor = Color.FromArgb(252, 165, 165);
        btn.FlatAppearance.MouseOverBackColor = Color.FromArgb(254, 226, 226);
    }

    public static Panel CreatePageHeader(string title, string subtitle, params Control[] rightControls)
    {
        var panel = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 2,
            RowCount = 1,
            Padding = new Padding(10, 8, 10, 8),
            BackColor = Color.White
        };
        panel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        panel.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

        var textPanel = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1,
            RowCount = 2,
            Margin = Padding.Empty
        };
        textPanel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        textPanel.Controls.Add(new Label
        {
            Text = title,
            AutoSize = true,
            Font = new Font("Segoe UI", 13.5f, FontStyle.Bold),
            ForeColor = HeaderFore,
            Margin = new Padding(0, 0, 0, 2)
        }, 0, 0);
        textPanel.Controls.Add(new Label
        {
            Text = subtitle,
            AutoSize = true,
            ForeColor = MutedFore,
            Margin = Padding.Empty
        }, 0, 1);

        panel.Controls.Add(textPanel, 0, 0);

        if (rightControls.Length > 0)
        {
            var actions = new FlowLayoutPanel
            {
                AutoSize = true,
                AutoSizeMode = AutoSizeMode.GrowAndShrink,
                FlowDirection = FlowDirection.RightToLeft,
                WrapContents = false,
                Anchor = AnchorStyles.Right,
                Margin = Padding.Empty
            };
            foreach (var c in rightControls)
                actions.Controls.Add(c);
            panel.Controls.Add(actions, 1, 0);
        }

        var wrapper = new Panel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            BackColor = Color.White
        };
        var divider = new Panel { Dock = DockStyle.Bottom, Height = 1, BackColor = GridBorder };
        wrapper.Controls.Add(panel);
        wrapper.Controls.Add(divider);
        return wrapper;
    }

    public static FlowLayoutPanel CreateActionFlowBar(
        DockStyle dock,
        FlowDirection direction = FlowDirection.LeftToRight,
        params Control[] controls)
    {
        var bar = new FlowLayoutPanel
        {
            Dock = dock,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            FlowDirection = direction,
            WrapContents = true,
            Padding = new Padding(8, 6, 8, 6),
            BackColor = BarBack
        };
        foreach (var c in controls)
        {
            if (c is Button b) StyleButton(b);
            bar.Controls.Add(c);
        }
        return bar;
    }

    public static TableLayoutPanel CreateCaptionActionBar(
        Label caption,
        DockStyle dock,
        bool shaded,
        params Button[] buttons)
    {
        var bar = new TableLayoutPanel
        {
            Dock = dock,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1 + buttons.Length,
            RowCount = 1,
            Padding = new Padding(8, 4, 8, 4),
            BackColor = shaded ? BarBack : SystemColors.Window
        };
        bar.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        caption.Dock = DockStyle.Fill;
        caption.AutoEllipsis = true;
        caption.TextAlign = ContentAlignment.MiddleLeft;
        caption.Margin = new Padding(0, 2, 8, 2);
        bar.Controls.Add(caption, 0, 0);

        for (var i = 0; i < buttons.Length; i++)
        {
            var btn = buttons[i];
            StyleButton(btn);
            btn.Anchor = AnchorStyles.Right;
            bar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            bar.Controls.Add(btn, i + 1, 0);
        }

        return bar;
    }

    public static TableLayoutPanel CreateBanner(Label label, bool shaded = false)
    {
        var panel = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1,
            RowCount = 1,
            Padding = new Padding(8, 5, 8, 5),
            BackColor = shaded ? BarBack : SystemColors.Window
        };
        panel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        panel.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        label.AutoSize = true;
        label.Dock = DockStyle.Fill;
        label.Margin = Padding.Empty;
        panel.Controls.Add(label, 0, 0);
        return panel;
    }

    public static void ConfigureAppearance(DataGridView grid)
    {
        grid.ReadOnly = true;
        grid.AllowUserToAddRows = false;
        grid.AllowUserToDeleteRows = false;
        grid.MultiSelect = false;
        grid.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
        grid.RowHeadersVisible = false;
        grid.BackgroundColor = Color.White;
        grid.BorderStyle = BorderStyle.FixedSingle;
        grid.CellBorderStyle = DataGridViewCellBorderStyle.SingleHorizontal;
        grid.GridColor = GridBorder;
        grid.EnableHeadersVisualStyles = false;
        grid.ColumnHeadersBorderStyle = DataGridViewHeaderBorderStyle.Single;
        grid.ColumnHeadersHeightSizeMode = DataGridViewColumnHeadersHeightSizeMode.AutoSize;
        grid.ColumnHeadersDefaultCellStyle = new DataGridViewCellStyle
        {
            BackColor = HeaderBack,
            ForeColor = HeaderFore,
            Font = new Font(SystemFonts.DefaultFont, FontStyle.Bold),
            Padding = new Padding(6, 6, 6, 6),
            WrapMode = DataGridViewTriState.False
        };
        grid.DefaultCellStyle = new DataGridViewCellStyle
        {
            Padding = new Padding(5, 4, 5, 4),
            SelectionBackColor = SelectionBack,
            SelectionForeColor = HeaderFore
        };
        grid.RowTemplate.Height = 30;

        // Reduce scroll/repaint flicker in WinForms DataGridView.
        typeof(DataGridView)
            .GetProperty("DoubleBuffered", BindingFlags.Instance | BindingFlags.NonPublic)
            ?.SetValue(grid, true, null);

        // Select the clicked row before context menu opens so right-click acts on that row.
        grid.CellMouseDown += (_, e) =>
        {
            if (e.Button != MouseButtons.Right || e.RowIndex < 0 || e.RowIndex >= grid.Rows.Count)
                return;

            var row = grid.Rows[e.RowIndex];
            if (!row.Selected)
            {
                grid.ClearSelection();
                row.Selected = true;
            }
            var cellIndex = e.ColumnIndex >= 0 && e.ColumnIndex < row.Cells.Count ? e.ColumnIndex : 0;
            if (row.Cells.Count > cellIndex && row.Cells[cellIndex].Visible)
                grid.CurrentCell = row.Cells[cellIndex];
        };
    }

    public static void Configure(DataGridView grid)
    {
        grid.Dock = DockStyle.Fill;
        grid.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.DisplayedCells;
        grid.AllowUserToResizeColumns = true;
        grid.ShowCellToolTips = true;
        ConfigureAppearance(grid);
    }

    public static void Bind<T>(DataGridView grid, IEnumerable<T> items)
    {
        var list = items.ToList();
        var useCappedAutoFit = grid.AutoSizeColumnsMode == DataGridViewAutoSizeColumnsMode.DisplayedCells ||
                               Equals(grid.Tag, "AutoFitCapped");
        if (useCappedAutoFit)
            grid.Tag = "AutoFitCapped";

        grid.DataSource = new SortableBindingList<T>(list);
        foreach (DataGridViewColumn col in grid.Columns)
            col.SortMode = DataGridViewColumnSortMode.Automatic;

        if (useCappedAutoFit && grid.Columns.Count > 0)
        {
            grid.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.None;
            grid.AutoResizeColumns(DataGridViewAutoSizeColumnsMode.DisplayedCells);
            foreach (DataGridViewColumn col in grid.Columns)
            {
                if (!col.Visible) continue;
                col.Width = Math.Clamp(col.Width, 68, 420);
            }
        }
    }

    public static void AttachRowTone<T>(DataGridView grid, Func<T, RowTone> classifier)
    {
        grid.RowPrePaint += (_, e) =>
        {
            if (e.RowIndex < 0 || e.RowIndex >= grid.Rows.Count)
                return;

            var row = grid.Rows[e.RowIndex];
            if (row.DataBoundItem is not T item)
                return;

            var color = classifier(item) switch
            {
                RowTone.Good => GoodBack,
                RowTone.Warn => WarnBack,
                RowTone.Bad => BadBack,
                _ => Color.White
            };

            row.DefaultCellStyle.BackColor = color;
            row.DefaultCellStyle.ForeColor = HeaderFore;
        };
    }

    /// <summary>
    /// Paints a friendly, centered plain-English explanation whenever a grid has zero rows so
    /// first-time users never wonder whether a blank box means loading, an error, or a strict filter.
    /// </summary>
    public static void AttachEmptyState(DataGridView grid, Func<string> messageProvider)
    {
        grid.Paint += (_, e) =>
        {
            if (grid.Rows.Count > 0 || grid.ClientSize.Width < 120 || grid.ClientSize.Height < 60)
                return;

            var message = messageProvider();
            if (string.IsNullOrWhiteSpace(message))
                return;

            var topOffset = grid.ColumnHeadersVisible ? grid.ColumnHeadersHeight : 0;
            var rect = new Rectangle(
                24,
                topOffset + 12,
                Math.Max(80, grid.ClientSize.Width - 48),
                Math.Max(40, grid.ClientSize.Height - topOffset - 24));

            using var font = new Font("Segoe UI", 10f, FontStyle.Regular);
            TextRenderer.DrawText(
                e.Graphics,
                message,
                font,
                rect,
                MutedFore,
                TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.WordBreak);
        };
        grid.DataSourceChanged += (_, _) => grid.Invalidate();
    }

    public static Control CreateColorLegendBar()
    {
        var panel = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            FlowDirection = FlowDirection.LeftToRight,
            Padding = new Padding(8, 3, 8, 3),
            BackColor = Color.White
        };

        void AddPill(string text, Color back, Color fore)
        {
            panel.Controls.Add(new Label
            {
                Text = text,
                AutoSize = true,
                Font = new Font("Segoe UI", 8.25f, FontStyle.Bold),
                BackColor = back,
                ForeColor = fore,
                BorderStyle = BorderStyle.FixedSingle,
                Padding = new Padding(6, 2, 6, 2),
                Margin = new Padding(0, 1, 8, 1)
            });
        }

        panel.Controls.Add(new Label
        {
            Text = "Color guide:",
            AutoSize = true,
            ForeColor = MutedFore,
            Font = new Font("Segoe UI", 8.25f),
            Margin = new Padding(0, 4, 8, 2)
        });
        AddPill("Green = all good", GoodBack, SuccessAccent);
        AddPill("Orange = look soon", WarnBack, WarnAccent);
        AddPill("Red = needs action", BadBack, DangerAccent);
        return panel;
    }

    public static TableLayoutPanel CreateFilterBar(string placeholder, out TextBox searchBox, params Control[] rightControls)
    {
        var panel = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 3 + rightControls.Length,
            RowCount = 1,
            Padding = new Padding(8, 4, 8, 4),
            BackColor = Color.White
        };

        var label = new Label
        {
            Text = "Filter:",
            AutoSize = true,
            Anchor = AnchorStyles.Left,
            Margin = new Padding(0, 6, 6, 6)
        };

        var box = new TextBox
        {
            Dock = DockStyle.Fill,
            Anchor = AnchorStyles.Left | AnchorStyles.Right,
            Margin = new Padding(0, 4, 6, 4),
            PlaceholderText = placeholder
        };
        box.KeyDown += (_, e) =>
        {
            if (e.KeyCode == Keys.Escape && box.Text.Length > 0)
            {
                box.Text = "";
                e.SuppressKeyPress = true;
            }
        };
        searchBox = box;

        var clear = new Button { Text = "Clear", Anchor = AnchorStyles.Right };
        StyleButton(clear, minWidth: 68);
        clear.Click += (_, _) => box.Text = "";

        panel.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        panel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        panel.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

        panel.Controls.Add(label, 0, 0);
        panel.Controls.Add(box, 1, 0);
        panel.Controls.Add(clear, 2, 0);

        for (var i = 0; i < rightControls.Length; i++)
        {
            var ctrl = rightControls[i];
            ctrl.Dock = DockStyle.None;
            ctrl.Anchor = AnchorStyles.Right;
            ctrl.Margin = new Padding(8, 5, 2, 5);
            panel.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            panel.Controls.Add(ctrl, 3 + i, 0);
        }

        return panel;
    }

    public static bool MatchesAny(string query, params string?[] fields)
    {
        if (string.IsNullOrWhiteSpace(query))
            return true;

        var terms = query.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        foreach (var term in terms)
        {
            var matched = fields.Any(f => !string.IsNullOrEmpty(f) && f.Contains(term, StringComparison.OrdinalIgnoreCase));
            if (!matched)
                return false;
        }
        return true;
    }

    public static void ExportGridToCsv(
        DataGridView grid,
        IWin32Window owner,
        string suggestedFileName,
        bool includeHiddenColumns = false)
    {
        var exportRows = grid.Rows.Cast<DataGridViewRow>().Where(r => !r.IsNewRow).ToList();
        if (exportRows.Count == 0)
        {
            MessageBox.Show(owner, "There are no rows in this list to export yet.", "Nothing to export",
                MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        var columns = grid.Columns.Cast<DataGridViewColumn>()
            .Where(c => includeHiddenColumns || c.Visible)
            .OrderBy(c => c.DisplayIndex)
            .ToList();

        if (columns.Count == 0)
        {
            MessageBox.Show(owner, "No columns are visible to export.", "Nothing to export",
                MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        using var sfd = new SaveFileDialog
        {
            Title = "Save list as CSV",
            Filter = "CSV file (*.csv)|*.csv",
            FileName = suggestedFileName
        };
        if (sfd.ShowDialog(owner) != DialogResult.OK)
            return;

        try
        {
            var headers = columns.Select(c => c.HeaderText);
            var rows = exportRows.Select(row => (IReadOnlyList<string>)columns
                .Select(col => Convert.ToString(row.Cells[col.Index].FormattedValue ?? row.Cells[col.Index].Value) ?? "")
                .ToList());

            var csv = ReportExportService.BuildTableCsv(headers, rows);
            File.WriteAllText(sfd.FileName, csv, new UTF8Encoding(encoderShouldEmitUTF8Identifier: true));
            MessageBox.Show(owner, $"Exported {exportRows.Count} row(s) to:\n{sfd.FileName}", "CSV export complete",
                MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            MessageBox.Show(owner, $"Could not save CSV file: {ex.Message}", "Export failed",
                MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }
}
