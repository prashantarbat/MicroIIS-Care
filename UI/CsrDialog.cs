using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;

namespace MicronIISSSLManager.UI;

/// <summary>
/// Generates LocalMachine CNG-backed PEM CSRs (RSA 2048/3072/4096 or ECDSA P-256/P-384)
/// and completes issued .cer/.crt/.p7b certificates into LocalMachine\My.
/// </summary>
public sealed class CsrDialog : Form
{
    private readonly CsrService _csr = new();
    private readonly TabControl _tabs = new() { Dock = DockStyle.Fill, Padding = new Point(10, 5) };

    private readonly TextBox _cn = new();
    private readonly TextBox _sans = new();
    private readonly ComboBox _algo = new() { DropDownStyle = ComboBoxStyle.DropDownList };
    private readonly TextBox _org = new();
    private readonly TextBox _ou = new();
    private readonly TextBox _city = new();
    private readonly TextBox _state = new();
    private readonly TextBox _country = new() { MaxLength = 2 };
    private readonly TextBox _friendly = new();
    private readonly TextBox _pemOutput = new()
    {
        Dock = DockStyle.Fill,
        Multiline = true,
        ReadOnly = true,
        ScrollBars = ScrollBars.Both,
        Font = new Font("Consolas", 9f),
        BackColor = SystemColors.Window
    };

    private readonly DataGridView _pendingGrid = new();
    private readonly TextBox _issuedFile = new();

    public string InstalledThumbprint { get; private set; } = "";
    public bool AnyCertificateInstalled { get; private set; }

    public CsrDialog(string initialHost = "")
    {
        Text = "CSR Generator & Pending Certificate Completion";
        GridHelper.ApplyAppIcon(this);
        Width = 880;
        Height = 640;
        MinimumSize = new Size(720, 520);
        StartPosition = FormStartPosition.CenterParent;

        _cn.Text = initialHost;
        _sans.Text = initialHost;
        _algo.Items.AddRange(["RSA 2048", "RSA 3072", "RSA 4096", "ECDSA P-256", "ECDSA P-384"]);
        _algo.SelectedIndex = 0;

        // Tab 1: Generate CSR
        var genTab = new TabPage("Generate New CSR") { Padding = new Padding(8) };
        var formTable = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 4,
            RowCount = 5,
            Padding = new Padding(4)
        };
        formTable.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        formTable.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));
        formTable.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        formTable.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 50));

        void AddField(int r, int c, string lbl, Control ctrl)
        {
            formTable.Controls.Add(new Label { Text = lbl, AutoSize = true, Anchor = AnchorStyles.Left, Margin = new Padding(4, 6, 6, 4) }, c, r);
            ctrl.Dock = DockStyle.Fill;
            ctrl.Margin = new Padding(0, 3, 10, 3);
            formTable.Controls.Add(ctrl, c + 1, r);
        }

        AddField(0, 0, "Common Name (CN)*", _cn);
        AddField(0, 2, "Key Algorithm", _algo);
        AddField(1, 0, "DNS SANs (comma-sep)", _sans);
        AddField(1, 2, "Friendly Name", _friendly);
        AddField(2, 0, "Organization (O)", _org);
        AddField(2, 2, "Org Unit (OU)", _ou);
        AddField(3, 0, "City / Locality (L)", _city);
        AddField(3, 2, "State (ST)", _state);
        AddField(4, 0, "Country (2-letter C)", _country);

        var genBtn = new Button { Text = "Generate CSR & Save…" };
        genBtn.Click += (_, _) => GenerateCsr();
        var copyPemBtn = new Button { Text = "Copy CSR PEM" };
        copyPemBtn.Click += (_, _) =>
        {
            if (_pemOutput.Text.Length > 0)
            {
                Clipboard.SetText(_pemOutput.Text);
                copyPemBtn.Text = "Copied";
            }
        };
        var genBar = GridHelper.CreateActionFlowBar(DockStyle.Top, FlowDirection.LeftToRight, genBtn, copyPemBtn);

        genTab.Controls.Add(_pemOutput);
        genTab.Controls.Add(genBar);
        genTab.Controls.Add(formTable);

        // Tab 2: Complete Pending Request
        var compTab = new TabPage("Complete Issued Certificate") { Padding = new Padding(8) };
        GridHelper.Configure(_pendingGrid);

        var browseIssued = new Button { Text = "Browse…", Anchor = AnchorStyles.Right };
        GridHelper.StyleButton(browseIssued, 82);
        browseIssued.Click += (_, _) =>
        {
            using var dlg = new OpenFileDialog
            {
                Title = "Select CA-issued certificate (.cer, .crt, .pem, .p7b)",
                Filter = "Certificates (*.cer;*.crt;*.pem;*.p7b)|*.cer;*.crt;*.pem;*.p7b|All files (*.*)|*.*"
            };
            if (dlg.ShowDialog(this) == DialogResult.OK)
                _issuedFile.Text = dlg.FileName;
        };

        var completeBtn = new Button { Text = "Complete && Install into LocalMachine\\My" };
        completeBtn.Click += (_, _) => CompleteSelected();
        var deletePending = new Button { Text = "Discard pending CSR" };
        deletePending.Click += (_, _) => DiscardSelected();

        var pickRow = new TableLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, ColumnCount = 3, RowCount = 1, Padding = new Padding(4) };
        pickRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        pickRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        pickRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        _issuedFile.Dock = DockStyle.Fill;
        pickRow.Controls.Add(new Label { Text = "Issued cert (.cer/.p7b):", AutoSize = true, Anchor = AnchorStyles.Left, Margin = new Padding(0, 6, 8, 6) }, 0, 0);
        pickRow.Controls.Add(_issuedFile, 1, 0);
        pickRow.Controls.Add(browseIssued, 2, 0);

        var compBar = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, completeBtn, deletePending);
        compTab.Controls.Add(_pendingGrid);
        compTab.Controls.Add(pickRow);
        compTab.Controls.Add(compBar);

        _tabs.TabPages.AddRange([genTab, compTab]);

        var close = new Button { Text = "Close", DialogResult = DialogResult.Cancel };
        var bottom = GridHelper.CreateCaptionActionBar(
            new Label { Text = $"Pending machine CSRs stored in {_csr.PendingFolder}" },
            DockStyle.Bottom, shaded: true, close);

        Controls.Add(_tabs);
        Controls.Add(bottom);
        CancelButton = close;

        RefreshPending();
    }

    private void RefreshPending() => GridHelper.Bind(_pendingGrid, _csr.GetPendingRequests());

    private void GenerateCsr()
    {
        try
        {
            var algoSel = _algo.SelectedItem?.ToString() ?? "RSA 2048";
            var isEcdsa = algoSel.StartsWith("ECDSA", StringComparison.OrdinalIgnoreCase);
            var size = algoSel.Contains("4096") ? 4096 : algoSel.Contains("3072") ? 3072 : algoSel.Contains("384") ? 384 : isEcdsa ? 256 : 2048;
            var sans = _sans.Text.Split([',', ';', '\r', '\n'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);

            using var save = new SaveFileDialog
            {
                Title = "Save Certificate Signing Request (PEM)",
                Filter = "CSR / PEM (*.csr;*.req;*.txt)|*.csr;*.req;*.txt",
                FileName = $"{(_cn.Text.Trim().Length > 0 ? _cn.Text.Trim().Replace("*", "_") : "server")}.csr"
            };
            var outputPath = save.ShowDialog(this) == DialogResult.OK ? save.FileName : null;

            var (rec, pem) = _csr.GenerateCsr(new CsrSpec(
                _cn.Text, sans, isEcdsa ? "ECDSA" : "RSA", size,
                _org.Text, _ou.Text, _city.Text, _state.Text, _country.Text, _friendly.Text),
                outputPath);

            _pemOutput.Text = pem;
            RefreshPending();
            MessageBox.Show(this,
                $"Generated {rec.KeyAlgorithm} CSR and saved to:\n{rec.CsrPath}\n\nSubmit this CSR to your CA, then use the 'Complete Issued Certificate' tab when the .cer / .p7b file arrives.",
                "CSR Generated", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "CSR generation failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private void CompleteSelected()
    {
        if (_pendingGrid.CurrentRow?.DataBoundItem is not PendingCsrRecord pending)
        {
            MessageBox.Show(this, "Select a pending CSR row first.", "Nothing selected", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }
        if (string.IsNullOrWhiteSpace(_issuedFile.Text))
        {
            MessageBox.Show(this, "Browse and select the issued .cer/.crt/.p7b file first.", "No file selected", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        try
        {
            var (ok, thumbprint, summary) = _csr.CompletePendingRequest(pending, _issuedFile.Text.Trim());
            if (!ok)
            {
                MessageBox.Show(this, summary, "Cannot complete certificate", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            InstalledThumbprint = thumbprint;
            AnyCertificateInstalled = true;
            RefreshPending();
            MessageBox.Show(this, summary, "Certificate Installed", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "Completion failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private void DiscardSelected()
    {
        if (_pendingGrid.CurrentRow?.DataBoundItem is not PendingCsrRecord pending) return;
        if (MessageBox.Show(this, $"Discard pending CSR metadata for '{pending.CommonName}' ({pending.Id})?", "Confirm discard", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes)
            return;
        CsrService.DeletePendingRecord(pending);
        RefreshPending();
    }
}
