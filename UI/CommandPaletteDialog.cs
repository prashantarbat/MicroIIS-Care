namespace MicronIISSSLManager.UI;

public sealed record QuickCommand(string Title, string Category, string Keywords, Action Execute);

/// <summary>
/// Fast Ctrl+K searchable launcher allowing admins and non-tech users to jump to any page,
/// wizard, diagnostic check, or server safety tool in a couple of keystrokes.
/// </summary>
public sealed class CommandPaletteDialog : Form
{
    private readonly IReadOnlyList<QuickCommand> _allCommands;
    private readonly TextBox _searchBox = new()
    {
        Dock = DockStyle.Top,
        Font = new Font("Segoe UI", 11.5f),
        PlaceholderText = "Type a task or tool (e.g. 'acme', 'patch', 'firewall', 'backup', 'demo')…"
    };
    private readonly ListBox _results = new()
    {
        Dock = DockStyle.Fill,
        Font = new Font("Segoe UI", 10.5f),
        BorderStyle = BorderStyle.FixedSingle,
        IntegralHeight = false
    };

    private sealed record PaletteItem(QuickCommand Command)
    {
        public override string ToString() => $"[{Command.Category}]  {Command.Title}";
    }

    public QuickCommand? SelectedCommand { get; private set; }

    public CommandPaletteDialog(IReadOnlyList<QuickCommand> commands)
    {
        _allCommands = commands;

        Text = "Quick Launch Commands (Ctrl+K)";
        GridHelper.ApplyAppIcon(this);
        Width = 640;
        Height = 460;
        MinimumSize = new Size(480, 340);
        StartPosition = FormStartPosition.CenterParent;
        BackColor = Color.White;
        Padding = new Padding(12);

        var hint = new Label
        {
            Text = "Up/Down to select • Enter to open • Esc to close",
            Dock = DockStyle.Bottom,
            AutoSize = true,
            ForeColor = Color.FromArgb(100, 116, 139),
            Padding = new Padding(0, 6, 0, 0)
        };

        _searchBox.TextChanged += (_, _) => Populate();
        _searchBox.KeyDown += (_, e) =>
        {
            if (e.KeyCode == Keys.Down && _results.Items.Count > 0)
            {
                _results.SelectedIndex = Math.Min(_results.Items.Count - 1, Math.Max(0, _results.SelectedIndex + 1));
                e.Handled = true;
            }
            else if (e.KeyCode == Keys.Up && _results.Items.Count > 0)
            {
                _results.SelectedIndex = Math.Max(0, _results.SelectedIndex - 1);
                e.Handled = true;
            }
            else if (e.KeyCode == Keys.Enter)
            {
                AcceptSelection();
                e.Handled = true;
            }
        };

        _results.DoubleClick += (_, _) => AcceptSelection();
        _results.KeyDown += (_, e) =>
        {
            if (e.KeyCode == Keys.Enter)
            {
                AcceptSelection();
                e.Handled = true;
            }
        };

        var cancelBtn = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel, Visible = false };
        Controls.Add(_results);
        Controls.Add(new Panel { Dock = DockStyle.Top, Height = 8, BackColor = Color.White });
        Controls.Add(_searchBox);
        Controls.Add(hint);
        Controls.Add(cancelBtn);
        CancelButton = cancelBtn;

        Populate();
        Shown += (_, _) => _searchBox.Focus();
    }

    private void Populate()
    {
        var query = _searchBox.Text.Trim();
        var terms = query.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

        var matched = _allCommands.Where(c =>
            terms.Length == 0 ||
            terms.All(t =>
                c.Title.Contains(t, StringComparison.OrdinalIgnoreCase) ||
                c.Category.Contains(t, StringComparison.OrdinalIgnoreCase) ||
                c.Keywords.Contains(t, StringComparison.OrdinalIgnoreCase)));

        _results.BeginUpdate();
        _results.Items.Clear();
        foreach (var cmd in matched)
            _results.Items.Add(new PaletteItem(cmd));
        if (_results.Items.Count > 0)
            _results.SelectedIndex = 0;
        _results.EndUpdate();
    }

    private void AcceptSelection()
    {
        if (_results.SelectedItem is PaletteItem item)
        {
            SelectedCommand = item.Command;
            DialogResult = DialogResult.OK;
            Close();
        }
    }
}
