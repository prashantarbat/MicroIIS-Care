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

        var bar = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, close, copy, revocationBtn);

        Controls.Add(box);
        Controls.Add(bar);
        CancelButton = close;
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
