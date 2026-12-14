using System.ComponentModel;
using System.Reflection;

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
    private static readonly Color GridBorder = Color.FromArgb(226, 232, 240);
    private static readonly Color HeaderBack = Color.FromArgb(241, 245, 249);
    private static readonly Color HeaderFore = Color.FromArgb(15, 23, 42);
    private static readonly Color SelectionBack = Color.FromArgb(219, 234, 254);

    public static void StyleButton(Button btn, int minWidth = 88)
    {
        btn.AutoSize = true;
        btn.AutoSizeMode = AutoSizeMode.GrowAndShrink;
        btn.MinimumSize = new Size(minWidth, 32);
        btn.Padding = new Padding(10, 4, 10, 4);
        btn.Margin = new Padding(4, 2, 4, 2);
        btn.UseVisualStyleBackColor = true;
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
        ConfigureAppearance(grid);
    }

    public static void Bind<T>(DataGridView grid, IEnumerable<T> items)
    {
        grid.DataSource = new SortableBindingList<T>(items);
        foreach (DataGridViewColumn col in grid.Columns)
            col.SortMode = DataGridViewColumnSortMode.Automatic;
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
}
