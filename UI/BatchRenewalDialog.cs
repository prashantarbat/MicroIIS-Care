using System.ComponentModel;
using System.Security;
using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;

namespace MicronIISSSLManager.UI;

/// <summary>
/// Dry-run overview and sequential commit dialog for all bindings that have a usable renewal
/// PFX in the handoff folder (optionally unlocked with a supplied PFX password).
/// </summary>
public sealed class BatchRenewalDialog : Form
{
    private sealed class BatchItem
    {
        public bool Selected { get; set; }
        public string SiteName { get; init; } = "";
        public string BindingInformation { get; init; } = "";
        public string HostName { get; init; } = "";
        public string Mode { get; init; } = "";
        public string PlanStatus { get; set; } = "";
        public string Outcome { get; set; } = "";
        public RenewalRow Row { get; init; } = new();
        public BindingRecord? Binding { get; init; }
        public bool Ready { get; set; }
    }

    private readonly IReadOnlyList<RenewalRow> _rows;
    private readonly IReadOnlyList<BindingRecord> _bindings;
    private readonly CcsState _ccs;
    private readonly string _handoffFolder;
    private readonly RenewalRunService _runs;
    private readonly RenewalHandoffService _handoff;
    private readonly TlsProbeService _probe;
    private readonly DataGridView _grid = new();
    private readonly TextBox _password = new() { UseSystemPasswordChar = true, Width = 200 };
    private readonly Button _rescan = new() { Text = "Check the folder again" };
    private readonly Button _commit = new() { Text = "Renew checked websites…" };
    private readonly Button _close = new() { Text = "Close" };
    private readonly Label _summary = new();
    private List<BatchItem> _items = new();
    private bool _running;

    public bool AnyCommitted { get; private set; }

    public BatchRenewalDialog(
        IReadOnlyList<RenewalRow> rows,
        IReadOnlyList<BindingRecord> bindings,
        CcsState ccs,
        string handoffFolder,
        RenewalRunService runs,
        RenewalHandoffService handoff,
        TlsProbeService probe)
    {
        _rows = rows;
        _bindings = bindings;
        _ccs = ccs;
        _handoffFolder = handoffFolder;
        _runs = runs;
        _handoff = handoff;
        _probe = probe;

        Text = "Renew several certificates at once";
        GridHelper.ApplyAppIcon(this);
        Width = 1080;
        Height = 600;
        MinimumSize = new Size(800, 420);
        StartPosition = FormStartPosition.CenterParent;

        _grid.Dock = DockStyle.Fill;
        GridHelper.ConfigureAppearance(_grid);
        _grid.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.DisplayedCells;
        _grid.AutoGenerateColumns = false;
        _grid.Columns.AddRange(
            new DataGridViewCheckBoxColumn { HeaderText = "Renew?", DataPropertyName = nameof(BatchItem.Selected), Width = 62 },
            new DataGridViewTextBoxColumn { HeaderText = "Website", DataPropertyName = nameof(BatchItem.SiteName), ReadOnly = true },
            new DataGridViewTextBoxColumn { HeaderText = "Address", DataPropertyName = nameof(BatchItem.BindingInformation), ReadOnly = true },
            new DataGridViewTextBoxColumn { HeaderText = "Web address", DataPropertyName = nameof(BatchItem.HostName), ReadOnly = true },
            new DataGridViewTextBoxColumn { HeaderText = "Where the certificate lives", DataPropertyName = nameof(BatchItem.Mode), ReadOnly = true },
            new DataGridViewTextBoxColumn { HeaderText = "What will happen", DataPropertyName = nameof(BatchItem.PlanStatus), ReadOnly = true },
            new DataGridViewTextBoxColumn { HeaderText = "Result", DataPropertyName = nameof(BatchItem.Outcome), ReadOnly = true });

        var saveVaultBtn = new Button { Text = "Save Password for Auto-Renewals…" };
        GridHelper.StyleButton(saveVaultBtn, minWidth: 220);
        saveVaultBtn.Click += (_, _) =>
        {
            using var pwd = CapturePassword();
            if (pwd is null)
            {
                MessageBox.Show(this, "Type the PFX password first, then click Save Password.", "Password needed", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return;
            }
            var (ok, err) = RenewalHandoffService.SaveHandoffPassword(pwd);
            MessageBox.Show(this, ok ? "Handoff PFX password saved encrypted (DPAPI) for automatic background --renew-handoff runs." : err,
                ok ? "Password saved" : "Save failed", MessageBoxButtons.OK, ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        };

        var pwdBar = GridHelper.CreateActionFlowBar(
            DockStyle.Top,
            FlowDirection.LeftToRight,
            new Label { Text = "Password for the new .pfx files (if they have one):", AutoSize = true, Margin = new Padding(0, 8, 6, 0) },
            _password,
            _rescan,
            saveVaultBtn);

        var bottom = GridHelper.CreateActionFlowBar(
            DockStyle.Bottom,
            FlowDirection.RightToLeft,
            _close,
            _commit);
        GridHelper.StylePrimaryButton(_commit, minWidth: 145);

        _rescan.Click += (_, _) => ScanPlans();
        _commit.Click += async (_, _) => await CommitSelectedAsync();
        _close.Click += (_, _) => Close();

        Controls.Add(_grid);
        Controls.Add(pwdBar);
        Controls.Add(GridHelper.CreateBanner(_summary));
        Controls.Add(bottom);
        CancelButton = _close;

        ScanPlans();
    }

    private SecureString? CapturePassword()
    {
        if (_password.Text.Length == 0)
            return RenewalHandoffService.LoadHandoffPassword();
        var s = new SecureString();
        foreach (var c in _password.Text) s.AppendChar(c);
        s.MakeReadOnly();
        return s;
    }

    private void ScanPlans()
    {
        if (_running) return;
        using var pwd = CapturePassword();
        var provider = new HandoffFolderProvider(_handoff, _handoffFolder, pwd);

        var byKey = _bindings
            .GroupBy(b => $"{b.SiteName}|{b.BindingInformation}", StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        _items = _rows.Select(row =>
        {
            var plan = _runs.Preview(row, _ccs, provider, pwd);
            byKey.TryGetValue($"{row.SiteName}|{row.BindingInformation}", out var binding);
            return new BatchItem
            {
                Selected = plan.Ready,
                SiteName = row.SiteName,
                BindingInformation = row.BindingInformation,
                HostName = row.HostName,
                Mode = row.UsesCcs ? "Shared certificate folder" : "On this server",
                PlanStatus = plan.Ready ? plan.Summary : $"Not ready: {plan.Error}",
                Outcome = plan.Ready ? "Waiting" : "Skipped",
                Row = row,
                Binding = binding,
                Ready = plan.Ready
            };
        }).ToList();

        _grid.DataSource = new BindingList<BatchItem>(_items);
        var readyCount = _items.Count(i => i.Ready);
        _summary.Text = $"Checked {_items.Count} website address(es) in {_handoffFolder}. {readyCount} are ready to renew. Check the boxes you want, then click 'Renew checked websites…'.";
        _commit.Enabled = readyCount > 0;
    }

    private async Task CommitSelectedAsync()
    {
        if (_running) return;
        var targets = _items.Where(i => i.Selected && i.Ready).ToList();
        if (targets.Count == 0)
        {
            MessageBox.Show(this, "No ready website is checked. Check at least one website first.", "Nothing checked", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        if (MessageBox.Show(
                this,
                $"Renew {targets.Count} website(s) now?\n\nMICRON will do them one at a time. It saves a backup copy before each change, then tests the website after.",
                "Confirm renewal",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning) != DialogResult.Yes)
        {
            return;
        }

        _running = true;
        _commit.Enabled = false;
        _rescan.Enabled = false;
        _close.Enabled = false;

        using var pwd = CapturePassword();
        var provider = new HandoffFolderProvider(_handoff, _handoffFolder, pwd);

        try
        {
            foreach (var item in targets)
            {
                item.Outcome = "Running…";
                _grid.Refresh();

                string writtenThumb;
                if (item.Row.UsesCcs)
                {
                    var res = await Task.Run(() => _runs.Commit(item.Row, _ccs, provider, pwd));
                    if (!res.Ok)
                    {
                        item.Outcome = $"Failed: {res.Result.Error}";
                        _grid.Refresh();
                        continue;
                    }
                    writtenThumb = res.Thumbprint;
                    AnyCommitted = true;
                }
                else
                {
                    if (item.Binding is null)
                    {
                        item.Outcome = "Failed: IIS binding not found";
                        _grid.Refresh();
                        continue;
                    }
                    var res = await Task.Run(() => _runs.CommitLocal(item.Row, _ccs, provider, item.Binding, pwd));
                    if (!res.Ok)
                    {
                        item.Outcome = $"Failed: {res.Error}";
                        _grid.Refresh();
                        continue;
                    }
                    writtenThumb = res.Thumbprint;
                    AnyCommitted = true;
                }

                if (item.Binding is not null && writtenThumb.Length > 0)
                {
                    var probe = await _probe.ProbeAsync(item.Binding);
                    item.Outcome = probe.Succeeded && IisService.Normalize(probe.ServedThumbprint) == IisService.Normalize(writtenThumb)
                        ? $"Renewed and tested ({probe.ServedThumbprint[..Math.Min(12, probe.ServedThumbprint.Length)]}…)"
                        : $"Renewed ({RenewalRunService.DescribeServed(writtenThumb, probe)})";
                }
                else
                {
                    item.Outcome = "Renewed";
                }

                _grid.Refresh();
            }

            _summary.Text = $"Finished: {targets.Count(t => t.Outcome.StartsWith("Renewed", StringComparison.Ordinal))} of {targets.Count} website(s) renewed.";
        }
        finally
        {
            _running = false;
            _rescan.Enabled = true;
            _close.Enabled = true;
            _commit.Enabled = true;
        }
    }
}
