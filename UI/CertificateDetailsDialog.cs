using System.Text;
using MicronIISSSLManager.Services;

namespace MicronIISSSLManager.UI;

/// <summary>
/// Read-only inspector showing full SANs, EKU, key algorithm/bit length, signature algorithm,
/// warnings, and the offline certification chain for any certificate.
/// </summary>
public sealed class CertificateDetailsDialog : Form
{
    public CertificateDetailsDialog(CertificateDetails details)
    {
        Text = $"Certificate Details — {details.Thumbprint}";
        GridHelper.ApplyAppIcon(this);
        Width = 860;
        Height = 640;
        MinimumSize = new Size(660, 440);
        StartPosition = FormStartPosition.CenterParent;

        var reportText = FormatReport(details);

        var summaryPanel = new Panel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            Padding = new Padding(14, 12, 14, 12),
            BackColor = details.Warnings.Count > 0 ? Color.FromArgb(255, 251, 235) : Color.FromArgb(236, 253, 245),
            BorderStyle = BorderStyle.FixedSingle
        };
        var summaryHeading = new Label
        {
            Text = details.Warnings.Count > 0
                ? $"Heads up — {details.Warnings.Count} thing(s) to check on this certificate"
                : "Looks good — this certificate is valid and has its private key",
            Dock = DockStyle.Top,
            AutoSize = true,
            Font = new Font("Segoe UI", 11.5f, FontStyle.Bold),
            ForeColor = details.Warnings.Count > 0 ? Color.FromArgb(146, 64, 14) : Color.FromArgb(22, 101, 52),
            Padding = new Padding(0, 0, 0, 4)
        };
        var summaryBody = new Label
        {
            Text = BuildPlainSummary(details),
            Dock = DockStyle.Top,
            AutoSize = true,
            MaximumSize = new Size(800, 0),
            Font = new Font("Segoe UI", 9.5f),
            ForeColor = Color.FromArgb(51, 65, 85)
        };
        summaryPanel.Controls.Add(summaryBody);
        summaryPanel.Controls.Add(summaryHeading);

        var box = new TextBox
        {
            Dock = DockStyle.Fill,
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Both,
            WordWrap = true,
            Font = new Font("Consolas", 9.5f),
            BackColor = SystemColors.Window,
            Text = reportText
        };

        var toggleTech = new Button
        {
            Text = "Hide technical details \u25B4",
            AutoSize = true,
            Margin = new Padding(0, 4, 0, 4)
        };
        GridHelper.StyleButton(toggleTech, minWidth: 185);
        toggleTech.Click += (_, _) =>
        {
            box.Visible = !box.Visible;
            toggleTech.Text = box.Visible ? "Hide technical details \u25B4" : "Show technical details \u25BE";
        };
        var toggleBar = GridHelper.CreateActionFlowBar(DockStyle.Top, FlowDirection.LeftToRight, toggleTech);

        var close = new Button { Text = "Close", DialogResult = DialogResult.Cancel };
        var copy = new Button { Text = "Copy summary" };
        copy.Click += (_, _) =>
        {
            Clipboard.SetText(box.Text);
            copy.Text = "Copied";
        };

        var revocationBtn = new Button { Text = "Check Online Revocation (CRL/OCSP)" };
        revocationBtn.Enabled = details.RawCertificate is { Length: > 0 };
        revocationBtn.Click += async (_, _) =>
        {
            if (details.RawCertificate is not { Length: > 0 }) return;
            revocationBtn.Enabled = false;
            var prev = revocationBtn.Text;
            revocationBtn.Text = "Checking CRL/OCSP…";
            try
            {
                var (revokedOrFailed, summary, lines) = await CertificateDetailService.CheckOnlineRevocationAsync(details.RawCertificate);
                if (IsDisposed) return;

                var append = new StringBuilder();
                append.AppendLine();
                append.AppendLine("============================================================");
                append.AppendLine($"On-Demand Online Revocation (CRL/OCSP) — {DateTime.Now:yyyy-MM-dd HH:mm:ss}");
                append.AppendLine($"Result: {summary}");
                foreach (var line in lines)
                    append.AppendLine($"  {line}");

                box.Text = reportText + append.ToString();
                box.Visible = true;
                toggleTech.Text = "Hide technical details \u25B4";
                box.SelectionStart = box.TextLength;
                box.ScrollToCaret();
                revocationBtn.Text = revokedOrFailed ? "Revocation Check: Issue/Offline" : "Online Revocation: OK";
            }
            catch (Exception ex)
            {
                if (!IsDisposed)
                {
                    MessageBox.Show(this, ex.Message, "Online revocation check failed", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    revocationBtn.Text = prev;
                }
            }
            finally
            {
                if (!IsDisposed) revocationBtn.Enabled = true;
            }
        };

        var isPartialChain = details.ChainSummary.Contains("PartialChain", StringComparison.OrdinalIgnoreCase) ||
                             details.Warnings.Any(w => w.Contains("PartialChain", StringComparison.OrdinalIgnoreCase) ||
                                                       w.Contains("incomplete", StringComparison.OrdinalIgnoreCase));

        var repairCaBtn = new Button
        {
            Text = "Import Intermediate CA (.cer/.p7b)…",
            Visible = isPartialChain
        };
        GridHelper.StyleButton(repairCaBtn, minWidth: 230);
        repairCaBtn.Click += (_, _) =>
        {
            using var ofd = new OpenFileDialog
            {
                Title = "Pick missing Intermediate CA certificate (.cer, .crt, .pem, .p7b)",
                Filter = "Certificate Files (*.cer;*.crt;*.pem;*.p7b)|*.cer;*.crt;*.pem;*.p7b|All Files (*.*)|*.*"
            };
            if (ofd.ShowDialog(this) != DialogResult.OK) return;
            var (ok, _, msg) = CertificateDetailService.ImportIntermediateCertificateToMachineCa(ofd.FileName);
            if (ok)
                ChangeJournalService.Record("Import Intermediate CA", details.Thumbprint, msg, "Installed in LocalMachine\\CA.", true);
            MessageBox.Show(this, msg, ok ? "Intermediate CA installed" : "Import failed", MessageBoxButtons.OK, ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
        };

        var repairKeyAclBtn = new Button
        {
            Text = "Grant IIS Key Read Access…",
            Visible = details.PrivateKeyNeedsIisReadRepair
        };
        GridHelper.StylePrimaryButton(repairKeyAclBtn, minWidth: 210);
        repairKeyAclBtn.Click += (_, _) =>
        {
            var (ok, msg) = PrivateKeyAclService.GrantIisReadAccessByThumbprint(details.Thumbprint);
            MessageBox.Show(this, msg, ok ? "Private key permission updated" : "Permission update failed", MessageBoxButtons.OK, ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
            if (ok)
            {
                repairKeyAclBtn.Enabled = false;
                repairKeyAclBtn.Text = "IIS Key Access Granted";
                summaryHeading.Text = "IIS key permission updated — read access granted";
                summaryHeading.ForeColor = Color.FromArgb(22, 101, 52);
                summaryPanel.BackColor = Color.FromArgb(236, 253, 245);
            }
        };

        var bar = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, close, copy, revocationBtn, repairCaBtn, repairKeyAclBtn);

        Controls.Add(box);
        Controls.Add(toggleBar);
        Controls.Add(summaryPanel);
        Controls.Add(bar);
        CancelButton = close;
    }

    private static string BuildPlainSummary(CertificateDetails d)
    {
        var domains = d.DnsNames.Count == 0
            ? d.Subject
            : string.Join(", ", d.DnsNames.Take(5)) + (d.DnsNames.Count > 5 ? $" (+{d.DnsNames.Count - 5} more)" : "");
        var lines = new List<string>
        {
            $"Web address(es): {domains}",
            $"Issued by: {d.Issuer}",
            $"Good until: {d.ValidTo}",
            $"Can website use it: {(d.HasPrivateKey.StartsWith("Yes", StringComparison.OrdinalIgnoreCase) ? "Yes (secret key present)" : "No — missing private key")}"
        };
        if (d.Warnings.Count > 0)
            lines.Add($"Note: {string.Join(" ", d.Warnings)}");
        if (d.ChainSummary.Contains("PartialChain", StringComparison.OrdinalIgnoreCase))
            lines.Add("Tip: PartialChain means an Intermediate CA certificate is missing on this server — phones and non-Windows browsers may reject HTTPS until you import it.");
        return string.Join(Environment.NewLine, lines);
    }

    private static string FormatReport(CertificateDetails d)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"Source:              {d.SourceLabel}");
        sb.AppendLine($"Subject:             {d.Subject}");
        sb.AppendLine($"Issuer:              {d.Issuer}");
        sb.AppendLine($"Thumbprint:          {d.Thumbprint}");
        sb.AppendLine($"Serial Number:       {d.SerialNumber}");
        sb.AppendLine($"Valid From:          {d.ValidFrom}");
        sb.AppendLine($"Valid To:            {d.ValidTo}");
        sb.AppendLine($"Signature Algorithm: {d.SignatureAlgorithm}");
        sb.AppendLine($"Public Key:          {d.PublicKeyInfo}");
        sb.AppendLine($"Private Key:         {d.HasPrivateKey}");
        if (!string.IsNullOrWhiteSpace(d.PrivateKeyAclSummary))
            sb.AppendLine($"Private Key ACL:     {d.PrivateKeyAclSummary}");
        sb.AppendLine($"Key Usage:           {d.KeyUsage}");
        sb.AppendLine($"Enhanced Key Usage:  {d.EnhancedKeyUsage}");
        sb.AppendLine($"Offline Chain:       {d.ChainSummary}");

        if (d.Warnings.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("WARNINGS:");
            foreach (var w in d.Warnings)
                sb.AppendLine($"  ! {w}");
        }

        sb.AppendLine();
        sb.AppendLine($"DNS Names ({d.DnsNames.Count}):");
        if (d.DnsNames.Count == 0)
            sb.AppendLine("  (none)");
        else
            foreach (var name in d.DnsNames)
                sb.AppendLine($"  - {name}");

        sb.AppendLine();
        sb.AppendLine("Offline Certification Chain:");
        if (d.ChainElements.Count == 0)
            sb.AppendLine("  (no chain elements built)");
        else
            foreach (var el in d.ChainElements)
                sb.AppendLine($"  {el}");

        return sb.ToString();
    }
}
