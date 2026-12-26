using System.Net;
using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;

namespace MicronIISSSLManager.UI;

/// <summary>
/// Interactive multi-server farm drift remediation dialog showing every drifted certificate/mode
/// row with checkboxes, TLS SCHANNEL parity across audited nodes, and an optional PFX file picker.
/// </summary>
public sealed class FarmDriftDialog : Form
{
    private sealed class DriftSelectionRow
    {
        public bool Apply { get; set; } = true;
        public string TargetServer { get; init; } = "";
        public string Site { get; init; } = "";
        public string Host { get; init; } = "";
        public string SslMode { get; init; } = "";
        public string CurrentThumbprint { get; init; } = "";
        public string TargetThumbprint { get; init; } = "";
        public string Action { get; init; } = "";
        [System.ComponentModel.Browsable(false)]
        public required FarmInventoryService.FarmDriftTarget Target { get; init; }
    }

    private readonly FarmInventoryService _farmService;
    private readonly IisService _iis;
    private readonly BackupService _backup;
    private readonly CcsState _localCcs;
    private readonly List<DriftSelectionRow> _rows;

    private readonly DataGridView _grid = new();
    private readonly Label _parityLabel = new() { AutoSize = true, MaximumSize = new Size(920, 0) };
    private readonly TextBox _pfxBox = new() { Width = 440, ReadOnly = true, PlaceholderText = "Optional .pfx certificate file to deploy across CCS / local bindings" };
    private readonly TextBox _pfxPasswordBox = new() { Width = 180, UseSystemPasswordChar = true, PlaceholderText = "PFX password (if any)" };
    private readonly Button _applyBtn = new() { Text = "Apply Selected Fixes" };
    private readonly Button _closeBtn = new() { Text = "Close", DialogResult = DialogResult.Cancel };

    public bool Changed { get; private set; }
    public string ResultSummary { get; private set; } = "";

    public FarmDriftDialog(
        FarmInventoryService farmService,
        IReadOnlyList<FarmInventoryService.FarmDriftTarget> plan,
        IReadOnlyList<string> auditedServers,
        IisService iis,
        BackupService backup,
        CcsState localCcs)
    {
        _farmService = farmService;
        _iis = iis;
        _backup = backup;
        _localCcs = localCcs;

        _rows = plan.Select(t => new DriftSelectionRow
        {
            Apply = true,
            TargetServer = t.TargetServer,
            Site = t.TargetSiteName,
            Host = string.IsNullOrWhiteSpace(t.HostName) ? t.TargetBindingInformation : t.HostName,
            SslMode = t.TargetSslMode,
            CurrentThumbprint = string.IsNullOrWhiteSpace(t.TargetCurrentThumbprint) ? "(none)" : t.TargetCurrentThumbprint,
            TargetThumbprint = t.SourceThumbprint,
            Action = t.RecommendedAction,
            Target = t
        }).ToList();

        Text = "Fix Certificate Drift Across Farm Servers";
        GridHelper.ApplyAppIcon(this);
        Width = 1020;
        Height = 620;
        MinimumSize = new Size(760, 480);
        StartPosition = FormStartPosition.CenterParent;
        BackColor = Color.White;

        var header = GridHelper.CreatePageHeader(
            "Fix certificate drift across farm servers",
            "Review drifted bindings, check TLS protocol parity across servers, optionally choose a .pfx file for CCS deployment, and apply.");

        var parityBanner = GridHelper.CreateBanner(_parityLabel, shaded: true);
        _parityLabel.Text = FarmInventoryService.SummarizeRemoteTlsParity(auditedServers);

        var pfxBtn = new Button { Text = "Choose .pfx…" };
        GridHelper.StyleButton(pfxBtn, minWidth: 115);
        pfxBtn.Click += (_, _) =>
        {
            using var ofd = new OpenFileDialog
            {
                Title = "Pick certificate (.pfx) to deploy across the farm",
                Filter = "Certificate Files (*.pfx;*.p12)|*.pfx;*.p12"
            };
            if (ofd.ShowDialog(this) == DialogResult.OK)
                _pfxBox.Text = ofd.FileName;
        };

        var pfxClearBtn = new Button { Text = "Clear" };
        GridHelper.StyleButton(pfxClearBtn, minWidth: 70);
        pfxClearBtn.Click += (_, _) => { _pfxBox.Text = ""; _pfxPasswordBox.Text = ""; };

        var pfxBar = GridHelper.CreateActionFlowBar(
            DockStyle.Top,
            FlowDirection.LeftToRight,
            new Label { Text = "Deploy .pfx:", AutoSize = true, Margin = new Padding(0, 7, 4, 0) },
            _pfxBox,
            pfxBtn,
            _pfxPasswordBox,
            pfxClearBtn);

        GridHelper.Configure(_grid);
        _grid.ReadOnly = false;
        GridHelper.Bind(_grid, _rows);
        foreach (DataGridViewColumn col in _grid.Columns)
            col.ReadOnly = col.Name != "Apply";

        _applyBtn.Click += async (_, _) => await ApplySelectedAsync();
        GridHelper.StylePrimaryButton(_applyBtn, minWidth: 175);
        GridHelper.StyleButton(_closeBtn, minWidth: 92);

        var bottom = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, _applyBtn, _closeBtn);

        Controls.Add(_grid);
        Controls.Add(pfxBar);
        Controls.Add(parityBanner);
        Controls.Add(header);
        Controls.Add(bottom);
        CancelButton = _closeBtn;
    }

    private async Task ApplySelectedAsync()
    {
        var selected = _rows.Where(r => r.Apply).Select(r => r.Target).ToList();
        if (selected.Count == 0)
        {
            MessageBox.Show(this, "Select at least one drifted binding row first.", "Nothing selected", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        _applyBtn.Enabled = false;
        try
        {
            var pfxPath = string.IsNullOrWhiteSpace(_pfxBox.Text) ? null : _pfxBox.Text.Trim();
            var pwd = _pfxPasswordBox.Text.Length == 0 ? null : _pfxPasswordBox.Text;
            var res = await _farmService.RemediateDriftAsync(selected, pfxPath, pwd, _iis, _backup, _localCcs);
            if (IsDisposed) return;

            ResultSummary = res.Summary;
            if (res.Details.Count > 0)
                Changed = true;

            ChangeJournalService.Record("Farm drift remediation", $"{selected.Count} binding(s)", res.Summary, string.Join(" | ", res.Details.Take(4)), res.Ok);
            MessageBox.Show(
                this,
                $"{res.Summary}\r\n\r\n{string.Join("\r\n", res.Details)}",
                "Farm drift update result",
                MessageBoxButtons.OK,
                res.Ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);

            if (res.Ok)
            {
                DialogResult = DialogResult.OK;
                Close();
            }
        }
        finally
        {
            if (!IsDisposed)
                _applyBtn.Enabled = true;
        }
    }
}
