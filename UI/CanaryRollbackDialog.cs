namespace MicronIISSSLManager.UI;

/// <summary>
/// Dead-man's switch confirmation dialog after applying a live certificate binding or web.config
/// policy. If the operator does not confirm within the countdown window (or clicks Undo Now),
/// the supplied rollback callback automatically restores backups so production lockouts self-heal.
/// </summary>
public sealed class CanaryRollbackDialog : Form
{
    private readonly System.Windows.Forms.Timer _timer = new() { Interval = 1000 };
    private readonly Label _countdownLabel = new();
    private readonly Label _probeLabel = new();
    private readonly Func<Task<(bool Ok, string Message)>> _rollbackAction;
    private readonly Func<Task<string>>? _liveProbeAction;
    private int _remainingSeconds;
    private bool _settled;

    public bool KeptChanges { get; private set; }
    public bool RolledBack { get; private set; }
    public string OutcomeMessage { get; private set; } = "";

    public CanaryRollbackDialog(
        string summary,
        Func<Task<(bool Ok, string Message)>> rollbackAction,
        Func<Task<string>>? liveProbeAction = null,
        int countdownSeconds = 60)
    {
        _rollbackAction = rollbackAction;
        _liveProbeAction = liveProbeAction;
        _remainingSeconds = Math.Clamp(countdownSeconds, 10, 300);

        Text = "60-Second Canary Safety Check";
        GridHelper.ApplyAppIcon(this);
        Width = 560;
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        StartPosition = FormStartPosition.CenterParent;
        AutoSize = true;
        AutoSizeMode = AutoSizeMode.GrowAndShrink;
        Padding = new Padding(18);
        BackColor = Color.White;

        var title = new Label
        {
            Text = "Confirm your website still works",
            AutoSize = true,
            Font = new Font("Segoe UI", 13f, FontStyle.Bold),
            ForeColor = Color.FromArgb(15, 23, 42)
        };
        var body = new Label
        {
            Text = summary + Environment.NewLine + Environment.NewLine +
                   "If you do not click 'Looks Good — Keep Changes' before the timer reaches zero, MICRO automatically restores your previous settings.",
            AutoSize = true,
            MaximumSize = new Size(510, 0),
            Margin = new Padding(0, 6, 0, 10),
            ForeColor = Color.FromArgb(51, 65, 85)
        };

        _countdownLabel.AutoSize = true;
        _countdownLabel.Font = new Font("Segoe UI", 14f, FontStyle.Bold);
        _countdownLabel.ForeColor = Color.FromArgb(180, 83, 9);
        _countdownLabel.Margin = new Padding(0, 4, 0, 6);

        _probeLabel.AutoSize = true;
        _probeLabel.MaximumSize = new Size(510, 0);
        _probeLabel.ForeColor = Color.FromArgb(71, 85, 105);
        _probeLabel.Margin = new Padding(0, 0, 0, 12);
        _probeLabel.Text = liveProbeAction is null ? "" : "Live health check: running…";

        var keepBtn = new Button { Text = "Looks Good — Keep Changes" };
        var undoBtn = new Button { Text = "Undo Changes Now" };
        GridHelper.StylePrimaryButton(keepBtn, minWidth: 215);
        GridHelper.StyleDangerButton(undoBtn, minWidth: 165);

        keepBtn.Click += (_, _) =>
        {
            _settled = true;
            _timer.Stop();
            KeptChanges = true;
            OutcomeMessage = "Confirmed — changes kept.";
            DialogResult = DialogResult.OK;
            Close();
        };

        undoBtn.Click += async (_, _) => await TriggerRollbackAsync("Cancelled by operator");

        FormClosing += (_, e) =>
        {
            if (!_settled && e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                _ = TriggerRollbackAsync("Window closed before confirmation");
            }
        };

        var bottom = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, keepBtn, undoBtn);
        var layout = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            FlowDirection = FlowDirection.TopDown,
            WrapContents = false,
            AutoSize = true
        };
        layout.Controls.Add(title);
        layout.Controls.Add(body);
        layout.Controls.Add(_countdownLabel);
        if (_liveProbeAction is not null)
            layout.Controls.Add(_probeLabel);

        Controls.Add(layout);
        Controls.Add(bottom);

        UpdateCountdownText();
        _timer.Tick += async (_, _) =>
        {
            if (_settled) return;
            _remainingSeconds--;
            UpdateCountdownText();
            if (_remainingSeconds <= 0)
                await TriggerRollbackAsync("Confirmation timer expired");
        };
        Shown += async (_, _) =>
        {
            _timer.Start();
            if (_liveProbeAction is not null)
            {
                try
                {
                    var probeText = await _liveProbeAction();
                    if (!IsDisposed)
                        _probeLabel.Text = $"Live health check: {probeText}";
                }
                catch (Exception ex)
                {
                    if (!IsDisposed)
                        _probeLabel.Text = $"Live health check: {ex.Message}";
                }
            }
        };
        Disposed += (_, _) => _timer.Dispose();
    }

    private void UpdateCountdownText() =>
        _countdownLabel.Text = $"Auto-undo in {_remainingSeconds} second(s)…";

    private async Task TriggerRollbackAsync(string reason)
    {
        if (_settled) return;
        _settled = true;
        _timer.Stop();
        _countdownLabel.Text = $"Reverting changes ({reason})…";
        _countdownLabel.ForeColor = Color.FromArgb(185, 28, 28);

        var (ok, message) = await _rollbackAction();
        if (IsDisposed) return;

        RolledBack = ok;
        OutcomeMessage = message;
        DialogResult = ok ? DialogResult.Abort : DialogResult.Cancel;
        Close();
    }
}
