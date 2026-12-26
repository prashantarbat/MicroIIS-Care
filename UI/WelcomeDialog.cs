using MicronIISSSLManager.Services;

namespace MicronIISSSLManager.UI;

public enum WelcomeAction
{
    Dashboard = 0,
    Patches = 1,
    CertificateWizard = 2,
    DemoMode = 3
}

/// <summary>
/// Beginner-friendly first-run chooser ("What are you here to do today?") giving any user
/// four clear starting points with a "Don't show again" preference.
/// </summary>
public sealed class WelcomeDialog : Form
{
    private readonly CheckBox _dontShowAgain = new()
    {
        Text = "Don't show this welcome screen again on startup",
        AutoSize = true
    };

    public WelcomeAction SelectedAction { get; private set; } = WelcomeAction.Dashboard;
    public bool DontShowAgain => _dontShowAgain.Checked;

    public WelcomeDialog()
    {
        Text = $"Welcome to {AppInfo.ProductName} (V{AppInfo.Version})";
        GridHelper.ApplyAppIcon(this);
        Width = 660;
        Height = 470;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        StartPosition = FormStartPosition.CenterParent;
        BackColor = Color.White;
        Padding = new Padding(18);

        var heading = new Label
        {
            Text = "What would you like to do today?",
            Dock = DockStyle.Top,
            AutoSize = true,
            Font = new Font("Segoe UI", 16f, FontStyle.Bold),
            ForeColor = Color.FromArgb(15, 23, 42),
            Padding = new Padding(0, 0, 0, 4)
        };

        var sub = new Label
        {
            Text = "Pick a starting point below. MICRO never changes IIS without your confirmation and saves backups first.",
            Dock = DockStyle.Top,
            AutoSize = true,
            MaximumSize = new Size(600, 0),
            ForeColor = Color.FromArgb(71, 85, 105),
            Padding = new Padding(0, 0, 0, 12)
        };

        var cards = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            FlowDirection = FlowDirection.TopDown,
            WrapContents = false,
            AutoScroll = true,
            BackColor = Color.White
        };

        cards.Controls.Add(MakeOptionButton(
            "1. Check IIS Security Patches (CVEs & Windows Updates)",
            "See whether this web server is missing Windows/IIS security fixes and install them.",
            WelcomeAction.Patches,
            primary: true));
        cards.Controls.Add(MakeOptionButton(
            "2. Put HTTPS / Let's Encrypt Certificate on a Website",
            "Import a .pfx file, request a free Let's Encrypt cert, or create a test certificate.",
            WelcomeAction.CertificateWizard,
            primary: false));
        cards.Controls.Add(MakeOptionButton(
            "3. Explore Safely in Demo / Practice Mode",
            "Practice with realistic sample websites (no IIS required, zero server changes).",
            WelcomeAction.DemoMode,
            primary: false));
        cards.Controls.Add(MakeOptionButton(
            "4. Go Straight to Main Dashboard",
            "Inspect live websites, certificates, HTTP.sys bindings, and IT Pro tools.",
            WelcomeAction.Dashboard,
            primary: false));

        var bottom = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.LeftToRight, _dontShowAgain);
        Controls.Add(cards);
        Controls.Add(sub);
        Controls.Add(heading);
        Controls.Add(bottom);
        CancelButton = cards.Controls.OfType<Button>().Last();
    }

    private Button MakeOptionButton(string title, string subtitle, WelcomeAction action, bool primary)
    {
        var btn = new Button
        {
            Width = 590,
            Height = 62,
            Text = $"{title}\r\n{subtitle}",
            TextAlign = ContentAlignment.MiddleLeft,
            Margin = new Padding(0, 0, 0, 8),
            Padding = new Padding(12, 4, 12, 4)
        };
        if (primary)
            GridHelper.StylePrimaryButton(btn, minWidth: 590);
        else
            GridHelper.StyleButton(btn, minWidth: 590);

        btn.Click += (_, _) =>
        {
            SelectedAction = action;
            DialogResult = DialogResult.OK;
            Close();
        };
        return btn;
    }
}
