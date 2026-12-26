using System.ComponentModel;
using System.Globalization;
using System.Security.Cryptography.X509Certificates;
using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;

namespace MicronIISSSLManager.UI;

/// <summary>
/// Filterable, sortable certificate picker for a specific binding. Automatically evaluates
/// compatibility (private key, validity dates, and hostname match) and offers inline PFX import
/// and certificate inspection so assigning a new certificate takes one step.
/// </summary>
public sealed class SmartCertificatePicker : Form
{
    private sealed class PickerRow
    {
        [DisplayName("Compatibility")]
        public string Compatibility { get; init; } = "";

        [DisplayName("Subject")]
        public string Subject { get; init; } = "";

        [DisplayName("Expires")]
        public string NotAfter { get; init; } = "";

        [DisplayName("DNS names")]
        public string DnsNames { get; init; } = "";

        [DisplayName("Private key")]
        public string HasPrivateKey { get; init; } = "";

        [DisplayName("Chain")]
        public string ChainStatus { get; init; } = "";

        [DisplayName("Thumbprint")]
        public string Thumbprint { get; init; } = "";

        [Browsable(false)]
        public bool IsCompatible { get; init; }

        [Browsable(false)]
        public CertificateRecord Record { get; init; } = new();
    }

    private readonly BindingRecord _binding;
    private readonly CertificateService _certService;
    private readonly DataGridView _grid = new();
    private readonly TextBox _filter;
    private readonly CheckBox _onlyCompatible = new() { Text = "Show only compatible certificates", AutoSize = true };
    private List<PickerRow> _allRows = new();

    public CertificateRecord? SelectedCertificate { get; private set; }
    public bool ImportedNewCertificate { get; private set; }

    public SmartCertificatePicker(
        BindingRecord binding,
        IReadOnlyList<CertificateRecord> initialRecords,
        CertificateService certService)
    {
        _binding = binding;
        _certService = certService;

        Text = $"Select certificate for {binding.SiteName} ({binding.BindingInformation})";
        GridHelper.ApplyAppIcon(this);
        Width = 1040;
        Height = 560;
        MinimumSize = new Size(760, 400);
        StartPosition = FormStartPosition.CenterParent;

        GridHelper.Configure(_grid);
        GridHelper.AttachRowTone<PickerRow>(_grid, r =>
            r.IsCompatible ? RowTone.Good
            : r.Compatibility.Contains("Expired", StringComparison.OrdinalIgnoreCase) ||
              r.Compatibility.Contains("No private key", StringComparison.OrdinalIgnoreCase)
                ? RowTone.Bad
                : RowTone.Warn);

        _grid.CellDoubleClick += (_, e) =>
        {
            if (e.RowIndex >= 0)
                AcceptSelected();
        };

        var header = new Label
        {
            Text = string.IsNullOrWhiteSpace(binding.HostName)
                ? $"Binding {binding.BindingInformation} has no host name (non-SNI endpoint)."
                : $"Target host name: {binding.HostName}  |  SSL mode: {binding.SslMode}"
        };
        var headerBanner = GridHelper.CreateBanner(header);

        _onlyCompatible.Dock = DockStyle.Right;
        _onlyCompatible.Padding = new Padding(8, 2, 8, 0);
        var filterBar = GridHelper.CreateFilterBar("Search subject, DNS name, or thumbprint…", out _filter, _onlyCompatible);
        _filter.TextChanged += (_, _) => ApplyFilter();
        _onlyCompatible.CheckedChanged += (_, _) => ApplyFilter();

        var ok = new Button { Text = "Select" };
        var cancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel };
        var importBtn = new Button { Text = "Import PFX…" };
        var detailsBtn = new Button { Text = "Details…" };

        ok.Click += (_, _) => AcceptSelected();
        importBtn.Click += (_, _) => ImportPfxInline();
        detailsBtn.Click += (_, _) => ShowSelectedDetails();

        var bottom = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, ok, cancel, detailsBtn, importBtn);
        GridHelper.StylePrimaryButton(ok, minWidth: 96);

        Controls.Add(_grid);
        Controls.Add(filterBar);
        Controls.Add(headerBanner);
        Controls.Add(bottom);
        AcceptButton = ok;
        CancelButton = cancel;

        BuildRows(initialRecords);
        _onlyCompatible.Checked = _allRows.Any(r => r.IsCompatible);
        ApplyFilter();
    }

    private void BuildRows(IReadOnlyList<CertificateRecord> records)
    {
        var now = DateTime.Now;
        var today = now.Date;
        var rows = new List<PickerRow>(records.Count);

        var loadedByStore = new Dictionary<string, Dictionary<string, X509Certificate2>>(StringComparer.OrdinalIgnoreCase);
        X509Certificate2? LookupCert(string thumbprint, string storeName)
        {
            var storeKey = string.IsNullOrWhiteSpace(storeName) ? "My" : storeName;
            if (!loadedByStore.TryGetValue(storeKey, out var map))
            {
                map = new Dictionary<string, X509Certificate2>(StringComparer.OrdinalIgnoreCase);
                try
                {
                    using var store = new X509Store(storeKey, StoreLocation.LocalMachine);
                    store.Open(OpenFlags.ReadOnly);
                    foreach (var c in store.Certificates)
                    {
                        var k = IisService.Normalize(c.Thumbprint);
                        if (!map.ContainsKey(k))
                            map[k] = c;
                        else
                            c.Dispose();
                    }
                }
                catch
                {
                    // Leave empty if store cannot be opened.
                }
                loadedByStore[storeKey] = map;
            }

            return map.TryGetValue(IisService.Normalize(thumbprint), out var found) ? found : null;
        }

        try
        {
            foreach (var rec in records)
            {
                var issues = new List<string>();
                if (!string.Equals(rec.HasPrivateKey, "Yes", StringComparison.OrdinalIgnoreCase))
                    issues.Add("No private key");

                if (DateTime.TryParseExact(rec.NotAfter, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var exp) &&
                    exp.Date < today)
                {
                    issues.Add("Expired");
                }

                if (!string.IsNullOrWhiteSpace(_binding.HostName))
                {
                    var cert = LookupCert(rec.Thumbprint, rec.StoreName);
                    if (cert is null)
                        issues.Add("Missing");
                    else
                    {
                        if (cert.NotBefore > now)
                            issues.Add("Not yet valid");
                        if (!CertificateService.CoversHost(cert, _binding.HostName))
                            issues.Add("Host mismatch");
                    }
                }

                var compatible = issues.Count == 0;
                rows.Add(new PickerRow
                {
                    Compatibility = compatible ? "Compatible" : string.Join("; ", issues),
                    Subject = rec.Subject,
                    NotAfter = rec.NotAfter,
                    DnsNames = rec.DnsNames,
                    HasPrivateKey = rec.HasPrivateKey,
                    ChainStatus = rec.ChainStatus,
                    Thumbprint = rec.Thumbprint,
                    IsCompatible = compatible,
                    Record = rec
                });
            }
        }
        finally
        {
            foreach (var map in loadedByStore.Values)
            foreach (var c in map.Values)
                c.Dispose();
        }

        _allRows = rows
            .OrderByDescending(r => r.IsCompatible)
            .ThenBy(r => r.Compatibility, StringComparer.OrdinalIgnoreCase)
            .ThenBy(r => r.Subject, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private void ApplyFilter(string? selectThumbprint = null)
    {
        var query = _filter.Text;
        var filtered = _allRows.Where(r =>
            (!_onlyCompatible.Checked || r.IsCompatible) &&
            GridHelper.MatchesAny(query, r.Compatibility, r.Subject, r.DnsNames, r.Thumbprint, r.NotAfter))
            .ToList();

        GridHelper.Bind(_grid, filtered);

        if (!string.IsNullOrWhiteSpace(selectThumbprint))
        {
            foreach (DataGridViewRow row in _grid.Rows)
            {
                if (row.DataBoundItem is PickerRow pr &&
                    IisService.Normalize(pr.Thumbprint) == IisService.Normalize(selectThumbprint))
                {
                    row.Selected = true;
                    _grid.CurrentCell = row.Cells[0];
                    break;
                }
            }
        }
    }

    private void AcceptSelected()
    {
        if (_grid.CurrentRow?.DataBoundItem is not PickerRow row)
        {
            MessageBox.Show(this, "Select a certificate first.", "Nothing selected", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return;
        }

        SelectedCertificate = row.Record;
        DialogResult = DialogResult.OK;
        Close();
    }

    private void ShowSelectedDetails()
    {
        if (_grid.CurrentRow?.DataBoundItem is not PickerRow row) return;
        var details = CertificateDetailService.FromMachineStore(row.Thumbprint, row.Record.StoreName);
        if (details is null)
        {
            MessageBox.Show(this, "Certificate is no longer present in the store.", "Not found", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }
        using var dlg = new CertificateDetailsDialog(details);
        dlg.ShowDialog(this);
    }

    private void ImportPfxInline()
    {
        using var picker = new OpenFileDialog
        {
            Filter = "PFX / PKCS#12 (*.pfx;*.p12)|*.pfx;*.p12",
            Title = "Select certificate PFX to import into LocalMachine\\My"
        };
        if (picker.ShowDialog(this) != DialogResult.OK) return;

        using var pwdDialog = new SecurePasswordDialog();
        if (pwdDialog.ShowDialog(this) != DialogResult.OK) return;

        using var pwd = pwdDialog.Password;
        try
        {
            using var cert = X509CertificateLoader.LoadPkcs12FromFile(
                picker.FileName,
                PfxFile.Reveal(pwd),
                X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.PersistKeySet);

            if (!cert.HasPrivateKey)
                throw new InvalidOperationException("The selected PFX does not contain a private key.");

            using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadWrite);
            store.Add(cert);

            ImportedNewCertificate = true;
            var importedThumb = cert.Thumbprint ?? "";

            BuildRows(_certService.GetMachineCertificates());
            if (!_allRows.Any(r => r.IsCompatible && IisService.Normalize(r.Thumbprint) == IisService.Normalize(importedThumb)))
                _onlyCompatible.Checked = false;
            ApplyFilter(importedThumb);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "PFX import failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }
}
