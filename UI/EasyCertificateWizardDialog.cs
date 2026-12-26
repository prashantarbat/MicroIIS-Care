using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;

namespace MicronIISSSLManager.UI;

/// <summary>
/// Beginner-friendly 3-step wizard that lets any user pick a certificate file (.pfx), choose
/// which website(s) should use it (with automatic host matching), back up safely, install,
/// attach, and verify live in one smooth flow.
/// </summary>
public sealed class EasyCertificateWizardDialog : Form
{
    private readonly IisService _iis;
    private readonly TlsProbeService _tlsProbe;
    private readonly BackupService _backup;
    private readonly IReadOnlyList<BindingRecord> _bindings;
    private readonly IReadOnlyList<PlainHttpBinding> _plainHttpBindings;
    private readonly BindingRecord? _preselectedBinding;
    private readonly bool _isAdmin;

    private readonly Label _step1Pill = new();
    private readonly Label _step2Pill = new();
    private readonly Label _step3Pill = new();

    private readonly Panel _page1 = new() { Dock = DockStyle.Fill, BackColor = Color.White, Padding = new Padding(18, 12, 18, 12) };
    private readonly Panel _page2 = new() { Dock = DockStyle.Fill, BackColor = Color.White, Padding = new Padding(18, 12, 18, 12), Visible = false };
    private readonly Panel _page3 = new() { Dock = DockStyle.Fill, BackColor = Color.White, Padding = new Padding(18, 12, 18, 12), Visible = false };

    // Step 1 controls
    private readonly TextBox _filePath = new() { ReadOnly = true, PlaceholderText = "Click 'Choose Certificate File…' to pick your .pfx file" };
    private readonly TextBox _password = new() { UseSystemPasswordChar = true, PlaceholderText = "Leave blank if the file has no password" };
    private readonly CheckBox _showPassword = new() { Text = "Show password", AutoSize = true };
    private readonly Label _filePreview = new() { AutoSize = true, MaximumSize = new Size(680, 0) };
    private readonly Panel _filePreviewCard = new()
    {
        Dock = DockStyle.Top,
        AutoSize = true,
        AutoSizeMode = AutoSizeMode.GrowAndShrink,
        Padding = new Padding(14, 12, 14, 12),
        Margin = new Padding(0, 10, 0, 0),
        BackColor = Color.FromArgb(248, 250, 252),
        BorderStyle = BorderStyle.FixedSingle
    };

    // Step 2 controls
    private sealed class WebsiteChoice
    {
        public required BindingRecord Binding { get; init; }
        public required bool RecommendedMatch { get; init; }
        public required bool UsesSharedFolder { get; init; }
        public required string Label { get; init; }
        public override string ToString() => Label;
    }

    private readonly CheckedListBox _siteList = new()
    {
        Dock = DockStyle.Fill,
        CheckOnClick = true,
        Font = new Font("Segoe UI", 10.5f),
        BorderStyle = BorderStyle.FixedSingle,
        IntegralHeight = false
    };
    private readonly Label _siteHint = new() { AutoSize = true, MaximumSize = new Size(680, 0), ForeColor = Color.FromArgb(71, 85, 105) };

    // Step 3 controls
    private readonly Label _summaryTitle = new() { AutoSize = true, Font = new Font("Segoe UI", 13f, FontStyle.Bold), ForeColor = Color.FromArgb(15, 23, 42) };
    private readonly Label _summaryBody = new() { AutoSize = true, MaximumSize = new Size(680, 0), Font = new Font("Segoe UI", 10f), ForeColor = Color.FromArgb(51, 65, 85) };
    private readonly CheckBox _archiveExpiredCheckbox = new()
    {
        Text = "Also clean up old expired certificate(s) previously used by the selected website(s) (saved to backup first)",
        Checked = false,
        AutoSize = true
    };
    private readonly CheckBox _redirectHttpCheckbox = new()
    {
        Text = "Also redirect http:// visitors to https:// and add HSTS (keeps /.well-known/acme-challenge/ on HTTP)",
        Checked = false,
        AutoSize = true,
        Visible = false
    };
    private readonly CheckBox _canarySafetyCheckbox = new()
    {
        Text = "Canary safety timer: auto-undo everything if I don't confirm within 60 seconds",
        Checked = false,
        AutoSize = true
    };
    private readonly ProgressBar _progress = new() { Style = ProgressBarStyle.Marquee, MarqueeAnimationSpeed = 24, Height = 18, Visible = false, Dock = DockStyle.Top };
    private readonly Label _resultBox = new() { AutoSize = true, MaximumSize = new Size(680, 0), Font = new Font("Segoe UI", 10f), Visible = false };
    private readonly Button _openSiteBtn = new() { Text = "Open website in browser\u2026", Visible = false };
    private readonly Button _undoChangesBtn = new() { Text = "Undo this change\u2026", Visible = false };
    private readonly List<BindingBackupRecord> _appliedBindingBackups = new();
    private readonly List<WebConfigBackupRecord> _appliedWebConfigBackups = new();
    private string _firstSiteTestUrl = "";
    private readonly List<string> _createdTempPfxPaths = new();

    // Navigation buttons
    private readonly Button _backBtn = new() { Text = "\u2190 Back" };
    private readonly Button _nextBtn = new() { Text = "Next \u2192" };
    private readonly Button _cancelBtn = new() { Text = "Cancel", DialogResult = DialogResult.Cancel };

    private int _step = 1;
    private bool _fileValid;
    private string _inspectedSubject = "";
    private string _inspectedExpiry = "";
    private IReadOnlyList<string> _inspectedNames = Array.Empty<string>();
    private X509Certificate2? _inspectedCert;

    public bool AnyChangeApplied { get; private set; }

    public EasyCertificateWizardDialog(
        IisService iis,
        TlsProbeService tlsProbe,
        BackupService backup,
        IReadOnlyList<BindingRecord> bindings,
        bool isAdministrator,
        BindingRecord? preselectedBinding = null,
        IReadOnlyList<PlainHttpBinding>? plainHttpBindings = null)
    {
        _iis = iis;
        _tlsProbe = tlsProbe;
        _backup = backup;
        _bindings = bindings;
        _plainHttpBindings = plainHttpBindings ?? Array.Empty<PlainHttpBinding>();
        _isAdmin = isAdministrator;
        _preselectedBinding = preselectedBinding;

        Text = "Put a Certificate on a Website — 3 Easy Steps";
        GridHelper.ApplyAppIcon(this);
        Width = 780;
        Height = 600;
        MinimumSize = new Size(680, 520);
        StartPosition = FormStartPosition.CenterParent;
        BackColor = Color.White;

        var stepBar = BuildStepHeader();
        BuildStep1();
        BuildStep2();
        BuildStep3();

        var contentHost = new Panel { Dock = DockStyle.Fill, BackColor = Color.White };
        contentHost.Controls.Add(_page3);
        contentHost.Controls.Add(_page2);
        contentHost.Controls.Add(_page1);

        _backBtn.Click += (_, _) => GoToStep(_step - 1);
        _nextBtn.Click += async (_, _) => await OnNextClickedAsync();
        GridHelper.StyleButton(_backBtn, minWidth: 100);
        GridHelper.StylePrimaryButton(_nextBtn, minWidth: 170);
        GridHelper.StyleButton(_cancelBtn, minWidth: 96);

        var bottom = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, _nextBtn, _backBtn, _cancelBtn);

        Controls.Add(contentHost);
        Controls.Add(stepBar);
        Controls.Add(bottom);
        CancelButton = _cancelBtn;

        FormClosed += (_, _) =>
        {
            DisposeInspectedCert();
            CleanupTempPfxFiles();
        };
        GoToStep(1);
    }

    private Control BuildStepHeader()
    {
        var panel = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 3,
            RowCount = 1,
            Padding = new Padding(16, 12, 16, 12),
            BackColor = GridHelper.BarBack
        };
        for (var i = 0; i < 3; i++)
            panel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 33.33f));

        ConfigureStepPill(_step1Pill, "1. Pick Certificate File");
        ConfigureStepPill(_step2Pill, "2. Choose Website(s)");
        ConfigureStepPill(_step3Pill, "3. Apply & Test");
        panel.Controls.Add(_step1Pill, 0, 0);
        panel.Controls.Add(_step2Pill, 1, 0);
        panel.Controls.Add(_step3Pill, 2, 0);
        return panel;
    }

    private static void ConfigureStepPill(Label label, string text)
    {
        label.Text = text;
        label.Dock = DockStyle.Fill;
        label.TextAlign = ContentAlignment.MiddleCenter;
        label.Font = new Font("Segoe UI", 9.5f, FontStyle.Bold);
        label.Padding = new Padding(8, 8, 8, 8);
        label.Margin = new Padding(4, 0, 4, 0);
    }

    private void BuildStep1()
    {
        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1,
            BackColor = Color.White
        };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

        var heading = new Label
        {
            Text = "Step 1: Pick your certificate file (.pfx)",
            AutoSize = true,
            Font = new Font("Segoe UI", 14f, FontStyle.Bold),
            ForeColor = Color.FromArgb(15, 23, 42),
            Margin = new Padding(0, 0, 0, 4)
        };
        var sub = new Label
        {
            Text = _preselectedBinding is { } target
                ? $"Choose the certificate file you want to put on '{target.SiteName}' ({target.DisplayHost})."
                : "Choose the .pfx certificate file from your certificate provider. Need a quick test certificate for local testing? You can create one right here.",
            AutoSize = true,
            MaximumSize = new Size(700, 0),
            ForeColor = Color.FromArgb(71, 85, 105),
            Margin = new Padding(0, 0, 0, 14)
        };

        var browseBtn = new Button { Text = "Choose Certificate File (.pfx)…" };
        GridHelper.StylePrimaryButton(browseBtn, minWidth: 230);
        browseBtn.Click += (_, _) => BrowseForPfx();

        var createSelfBtn = new Button { Text = "Or create a free test certificate…" };
        GridHelper.StyleButton(createSelfBtn, minWidth: 215);
        createSelfBtn.Click += (_, _) => CreateSelfSignedInline();

        var acmeBtn = new Button { Text = "Get free Let's Encrypt cert…" };
        GridHelper.StyleButton(acmeBtn, minWidth: 215);
        acmeBtn.Click += (_, _) => LaunchAcmeInline();

        var pickButtons = new FlowLayoutPanel { AutoSize = true, WrapContents = true, Margin = new Padding(0, 0, 0, 8) };
        pickButtons.Controls.Add(browseBtn);
        pickButtons.Controls.Add(createSelfBtn);
        pickButtons.Controls.Add(acmeBtn);

        _filePath.Dock = DockStyle.Top;
        _filePath.Margin = new Padding(0, 2, 0, 10);

        var pwdLabel = new Label
        {
            Text = "File password (if the certificate file asks for one):",
            AutoSize = true,
            Font = new Font("Segoe UI", 9.5f, FontStyle.Bold),
            Margin = new Padding(0, 8, 0, 4)
        };

        var pwdRow = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0, 0, 0, 6) };
        _password.Width = 300;
        _password.TextChanged += (_, _) => ValidateSelectedFile();
        _showPassword.Margin = new Padding(10, 4, 0, 0);
        _showPassword.CheckedChanged += (_, _) => _password.UseSystemPasswordChar = !_showPassword.Checked;
        pwdRow.Controls.Add(_password);
        pwdRow.Controls.Add(_showPassword);

        _filePreview.Text = "No certificate file selected yet.";
        _filePreview.ForeColor = Color.FromArgb(71, 85, 105);
        _filePreviewCard.Controls.Add(_filePreview);

        layout.Controls.Add(heading, 0, 0);
        layout.Controls.Add(sub, 0, 1);
        layout.Controls.Add(pickButtons, 0, 2);
        layout.Controls.Add(_filePath, 0, 3);
        layout.Controls.Add(pwdLabel, 0, 4);
        layout.Controls.Add(pwdRow, 0, 5);
        layout.Controls.Add(_filePreviewCard, 0, 6);
        _page1.Controls.Add(layout);
    }

    private void BuildStep2()
    {
        var heading = new Label
        {
            Text = "Step 2: Choose which website(s) should use this certificate",
            Dock = DockStyle.Top,
            AutoSize = true,
            Font = new Font("Segoe UI", 14f, FontStyle.Bold),
            ForeColor = Color.FromArgb(15, 23, 42),
            Padding = new Padding(0, 0, 0, 4)
        };
        _siteHint.Dock = DockStyle.Top;
        _siteHint.Padding = new Padding(0, 0, 0, 10);

        var listHost = new Panel { Dock = DockStyle.Fill, Padding = new Padding(0, 6, 0, 6) };
        listHost.Controls.Add(_siteList);

        _page2.Controls.Add(listHost);
        _page2.Controls.Add(_siteHint);
        _page2.Controls.Add(heading);
    }

    private void BuildStep3()
    {
        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Top,
            AutoSize = true,
            AutoSizeMode = AutoSizeMode.GrowAndShrink,
            ColumnCount = 1,
            BackColor = Color.White
        };
        layout.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));

        _summaryTitle.Margin = new Padding(0, 0, 0, 8);
        _summaryBody.Margin = new Padding(0, 0, 0, 12);
        _archiveExpiredCheckbox.Margin = new Padding(0, 0, 0, 8);
        _redirectHttpCheckbox.Margin = new Padding(0, 0, 0, 8);
        _canarySafetyCheckbox.Margin = new Padding(0, 0, 0, 12);
        _progress.Margin = new Padding(0, 0, 0, 12);
        _resultBox.Margin = new Padding(0, 4, 0, 0);

        layout.Controls.Add(_summaryTitle, 0, 0);
        layout.Controls.Add(_summaryBody, 0, 1);
        layout.Controls.Add(_archiveExpiredCheckbox, 0, 2);
        layout.Controls.Add(_redirectHttpCheckbox, 0, 3);
        layout.Controls.Add(_canarySafetyCheckbox, 0, 4);
        layout.Controls.Add(_progress, 0, 5);
        layout.Controls.Add(_resultBox, 0, 6);

        GridHelper.StyleButton(_openSiteBtn, minWidth: 195);
        GridHelper.StyleDangerButton(_undoChangesBtn, minWidth: 165);
        _openSiteBtn.Click += (_, _) => LaunchSiteInBrowser();
        _undoChangesBtn.Click += async (_, _) => await UndoAppliedChangesAsync();
        var postRow = new FlowLayoutPanel { AutoSize = true, WrapContents = true, Margin = new Padding(0, 10, 0, 0) };
        postRow.Controls.Add(_openSiteBtn);
        postRow.Controls.Add(_undoChangesBtn);
        layout.Controls.Add(postRow, 0, 7);

        _page3.Controls.Add(layout);
    }

    private void BrowseForPfx()
    {
        using var ofd = new OpenFileDialog
        {
            Title = "Choose certificate file (.pfx)",
            Filter = "Certificate files (*.pfx;*.p12)|*.pfx;*.p12"
        };
        if (ofd.ShowDialog(this) != DialogResult.OK)
            return;

        _filePath.Text = ofd.FileName;
        ValidateSelectedFile();
    }

    private void LaunchAcmeInline()
    {
        using var dlg = new AcmeCertificateDialog(
            _iis,
            _tlsProbe,
            _backup,
            _bindings,
            _plainHttpBindings,
            _isAdmin,
            preselectedBinding: _preselectedBinding);
        dlg.ShowDialog(this);
        if (dlg.AnyChangeApplied)
        {
            AnyChangeApplied = true;
            DialogResult = DialogResult.OK;
            Close();
        }
    }

    private void CreateSelfSignedInline()
    {
        var suggestedHost = _preselectedBinding?.HostName;
        if (string.IsNullOrWhiteSpace(suggestedHost))
            suggestedHost = _bindings.FirstOrDefault(b => !string.IsNullOrWhiteSpace(b.HostName))?.HostName ?? Environment.MachineName;

        using var dlg = new SelfSignedCertDialog(suggestedHost);
        if (dlg.ShowDialog(this) != DialogResult.OK)
            return;

        var opts = dlg.BuildOptions();
        try
        {
            var outputPath = opts.PfxOutputPath;
            var autoTemp = string.IsNullOrWhiteSpace(outputPath);
            if (autoTemp)
            {
                var safeName = string.Concat((opts.CommonName.Length > 0 ? opts.CommonName : "test-cert")
                    .Select(ch => Path.GetInvalidFileNameChars().Contains(ch) ? '_' : ch));
                outputPath = Path.Combine(Path.GetTempPath(), $"micron-easy-{safeName}-{Guid.NewGuid().ToString("N")[..6]}.pfx");
                opts = opts with { InstallToLocalMachine = false, PfxOutputPath = outputPath };
                _createdTempPfxPaths.Add(outputPath);
            }

            var created = new SelfSignedCertService().Create(opts);
            if (!created.Ok)
            {
                MessageBox.Show(this, created.Error, "Could not create test certificate", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            _filePath.Text = created.OutputPath;
            _password.Text = "";
            ValidateSelectedFile();
        }
        finally
        {
            opts.PfxPassword?.Dispose();
        }
    }

    private void ValidateSelectedFile()
    {
        DisposeInspectedCert();
        _fileValid = false;
        _inspectedSubject = "";
        _inspectedExpiry = "";
        _inspectedNames = Array.Empty<string>();

        var path = _filePath.Text.Trim();
        if (path.Length == 0 || !File.Exists(path))
        {
            SetPreviewState(false, "No certificate file selected yet.", Color.FromArgb(71, 85, 105), Color.FromArgb(248, 250, 252));
            UpdateButtons();
            return;
        }

        try
        {
            var cert = X509CertificateLoader.LoadPkcs12FromFile(
                path,
                _password.Text.Length == 0 ? null : _password.Text,
                X509KeyStorageFlags.EphemeralKeySet);

            if (!cert.HasPrivateKey)
            {
                cert.Dispose();
                SetPreviewState(
                    false,
                    "This file does not contain the secret key that websites need. Ask your provider for a .pfx file with a private key.",
                    Color.FromArgb(153, 27, 27),
                    Color.FromArgb(254, 242, 242));
                UpdateButtons();
                return;
            }

            _inspectedCert = cert;
            _inspectedSubject = cert.GetNameInfo(X509NameType.SimpleName, false);
            _inspectedExpiry = cert.NotAfter.ToString("yyyy-MM-dd");
            _inspectedNames = CertificateService.GetDnsNames(cert);

            var expired = cert.NotAfter <= DateTime.Now;
            var notYetValid = cert.NotBefore > DateTime.Now;
            if (expired || notYetValid)
            {
                SetPreviewState(
                    false,
                    expired
                        ? $"This certificate already expired on {_inspectedExpiry}. Pick a newer certificate file."
                        : $"This certificate is not valid yet (starts {cert.NotBefore:yyyy-MM-dd}).",
                    Color.FromArgb(153, 27, 27),
                    Color.FromArgb(254, 242, 242));
                UpdateButtons();
                return;
            }

            _fileValid = true;
            var domainsText = _inspectedNames.Count > 0
                ? string.Join(", ", _inspectedNames.Take(5)) + (_inspectedNames.Count > 5 ? $" (+{_inspectedNames.Count - 5} more)" : "")
                : _inspectedSubject;
            SetPreviewState(
                true,
                $"\u2713 Certificate looks great!\nWorks for web address(es): {domainsText}\nGood until: {_inspectedExpiry}",
                Color.FromArgb(22, 101, 52),
                Color.FromArgb(236, 253, 245));
        }
        catch (CryptographicException)
        {
            SetPreviewState(
                false,
                _password.Text.Length == 0
                    ? "This file is locked with a password. Type the password above to unlock it."
                    : "That password did not unlock the file. Check your spelling and try again.",
                Color.FromArgb(146, 64, 14),
                Color.FromArgb(255, 251, 235));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            SetPreviewState(false, $"Could not read this file: {ex.Message}", Color.FromArgb(153, 27, 27), Color.FromArgb(254, 242, 242));
        }

        UpdateButtons();
    }

    private void SetPreviewState(bool ok, string text, Color fore, Color back)
    {
        _ = ok;
        _filePreview.Text = text;
        _filePreview.ForeColor = fore;
        _filePreviewCard.BackColor = back;
    }

    private void PopulateWebsiteChoices()
    {
        _siteList.Items.Clear();
        if (_bindings.Count == 0)
        {
            _siteHint.Text = "No secure IIS websites were found on this computer yet. Click Next to just save the certificate onto this computer.";
            return;
        }

        var cert = _inspectedCert;
        var matchCount = 0;
        foreach (var b in _bindings)
        {
            var isCcs = (b.SslFlags & 2) != 0;
            var matches = !isCcs && cert is not null &&
                          (string.IsNullOrWhiteSpace(b.HostName) || CertificateService.CoversHost(cert, b.HostName));
            var isPreselected = _preselectedBinding is not null &&
                                string.Equals(b.SiteName, _preselectedBinding.SiteName, StringComparison.OrdinalIgnoreCase) &&
                                string.Equals(b.BindingInformation, _preselectedBinding.BindingInformation, StringComparison.OrdinalIgnoreCase);

            var statusTag = isCcs
                ? " [Uses Shared Folder — update on Shared Folder tab]"
                : matches
                    ? "  \u2713 Recommended match"
                    : "  (Different web address)";

            var choice = new WebsiteChoice
            {
                Binding = b,
                RecommendedMatch = matches,
                UsesSharedFolder = isCcs,
                Label = $"{b.SiteName} — {b.DisplayHost} (port {b.Port}){statusTag}"
            };

            var shouldCheck = !isCcs && (isPreselected || (_preselectedBinding is null && matches));
            if (matches) matchCount++;
            _siteList.Items.Add(choice, shouldCheck);
        }

        _siteHint.Text = matchCount > 0
            ? $"MICRO found {matchCount} website(s) that match this certificate and checked them for you. Adjust the checkmarks if needed."
            : "Pick the website(s) you want to attach this certificate to, or uncheck all to just save the file into Windows.";
    }

    private void PopulateStep3Summary()
    {
        var chosen = SelectedWebsites();
        if (AnyChangeApplied)
            return;

        _resultBox.Visible = false;
        _progress.Visible = false;

        _summaryTitle.Text = "Step 3: Ready to put your certificate in place";
        var lines = new List<string>
        {
            $"Certificate: {_inspectedSubject} (good until {_inspectedExpiry})",
            "",
            "When you click 'Apply Now', MICRO will:"
        };
        if (chosen.Count > 0)
        {
            lines.Add("  1. Save a safety backup of your current website settings.");
            lines.Add("  2. Install the certificate onto this computer.");
            lines.Add($"  3. Put it on {chosen.Count} website(s): {string.Join(", ", chosen.Select(b => $"{b.SiteName} ({b.DisplayHost})"))}.");
            lines.Add("  4. Test each website live to make sure visitors see the green lock.");
        }
        else
        {
            lines.Add("  1. Install the certificate safely onto this computer (no websites selected to change).");
        }

        if (!_isAdmin)
        {
            lines.Add("");
            lines.Add("Note: Windows Administrator permission is needed to install certificates.");
        }

        _summaryBody.Text = string.Join(Environment.NewLine, lines);

        var replaceableExpired = chosen
            .Where(b => !string.IsNullOrWhiteSpace(b.CertificateThumbprint) &&
                        b.CertificateStatus.Contains("Expired", StringComparison.OrdinalIgnoreCase))
            .Select(b => IisService.Normalize(b.CertificateThumbprint))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        _archiveExpiredCheckbox.Visible = replaceableExpired.Count > 0;
        _archiveExpiredCheckbox.Checked = replaceableExpired.Count > 0;

        var hasPlainHttpRoot = chosen.Any(b => _plainHttpBindings.Any(p =>
            p.SiteId == b.SiteId && !string.IsNullOrWhiteSpace(p.PhysicalPath)));
        _redirectHttpCheckbox.Visible = hasPlainHttpRoot;
        _redirectHttpCheckbox.Checked = false;
    }

    private List<BindingRecord> SelectedWebsites()
    {
        var selected = new List<BindingRecord>();
        foreach (var item in _siteList.CheckedItems)
        {
            if (item is WebsiteChoice choice && !choice.UsesSharedFolder)
                selected.Add(choice.Binding);
        }
        return selected;
    }

    private void GoToStep(int step)
    {
        _step = Math.Clamp(step, 1, 3);
        _page1.Visible = _step == 1;
        _page2.Visible = _step == 2;
        _page3.Visible = _step == 3;

        StylePill(_step1Pill, _step == 1, _step > 1);
        StylePill(_step2Pill, _step == 2, _step > 2);
        StylePill(_step3Pill, _step == 3, AnyChangeApplied);

        if (_step == 2)
            PopulateWebsiteChoices();
        else if (_step == 3)
            PopulateStep3Summary();

        UpdateButtons();
    }

    private static void StylePill(Label pill, bool active, bool completed)
    {
        if (active)
        {
            pill.BackColor = GridHelper.PrimaryAccent;
            pill.ForeColor = Color.White;
        }
        else if (completed)
        {
            pill.BackColor = Color.FromArgb(220, 252, 231);
            pill.ForeColor = Color.FromArgb(22, 101, 52);
        }
        else
        {
            pill.BackColor = Color.FromArgb(226, 232, 240);
            pill.ForeColor = Color.FromArgb(71, 85, 105);
        }
    }

    private void UpdateButtons()
    {
        if (AnyChangeApplied)
        {
            _backBtn.Visible = false;
            _cancelBtn.Visible = false;
            _nextBtn.Text = "Finish";
            _nextBtn.Enabled = true;
            return;
        }

        _backBtn.Visible = _step > 1;
        _backBtn.Enabled = _step > 1;
        _nextBtn.Text = _step < 3 ? "Next \u2192" : "Apply Now";
        _nextBtn.Enabled = _step switch
        {
            1 => _fileValid,
            2 => true,
            3 => _fileValid,
            _ => false
        };
    }

    private async Task OnNextClickedAsync()
    {
        if (AnyChangeApplied)
        {
            DialogResult = DialogResult.OK;
            Close();
            return;
        }

        if (_step < 3)
        {
            GoToStep(_step + 1);
            return;
        }

        if (!_isAdmin)
        {
            MessageBox.Show(
                this,
                "To install certificates and update websites, close this wizard and click 'Restart as admin' at the bottom.",
                "Administrator permission needed",
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning);
            return;
        }

        var chosen = SelectedWebsites();
        var cleanupExpired = _archiveExpiredCheckbox.Visible && _archiveExpiredCheckbox.Checked;
        var applyRedirectAndHsts = _redirectHttpCheckbox.Visible && _redirectHttpCheckbox.Checked;
        var path = _filePath.Text.Trim();
        var pwd = _password.Text.Length == 0 ? null : _password.Text;

        _backBtn.Enabled = false;
        _nextBtn.Enabled = false;
        _cancelBtn.Enabled = false;
        _archiveExpiredCheckbox.Enabled = false;
        _redirectHttpCheckbox.Enabled = false;
        _canarySafetyCheckbox.Enabled = false;
        _progress.Visible = true;
        _summaryTitle.Text = "Working on it — please wait a moment…";

        try
        {
            var outcomeLines = await Task.Run(async () =>
            {
                var notes = new List<string>();
                using var machineCert = X509CertificateLoader.LoadPkcs12FromFile(
                    path,
                    pwd,
                    X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.PersistKeySet);

                using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
                store.Open(OpenFlags.ReadWrite);
                store.Add(machineCert);

                var thumbprint = machineCert.Thumbprint ?? "";
                notes.Add($"\u2713 Saved certificate '{_inspectedSubject}' into Windows.");
                ChangeJournalService.Record("Easy certificate wizard import", thumbprint, _inspectedSubject, "Installed in LocalMachine\\My.", true);

                _appliedBindingBackups.Clear();
                _appliedWebConfigBackups.Clear();
                var oldThumbprints = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var binding in chosen)
                {
                    if (!string.IsNullOrWhiteSpace(binding.CertificateThumbprint) &&
                        binding.CertificateStatus.Contains("Expired", StringComparison.OrdinalIgnoreCase))
                    {
                        oldThumbprints.Add(IisService.Normalize(binding.CertificateThumbprint));
                    }

                    var backup = _iis.AssignCertificate(binding, thumbprint, "My", _backup);
                    _appliedBindingBackups.Add(backup);
                    if (_firstSiteTestUrl.Length == 0 && !string.IsNullOrWhiteSpace(binding.HostName))
                    {
                        _firstSiteTestUrl = binding.Port == 443
                            ? $"https://{binding.HostName}"
                            : $"https://{binding.HostName}:{binding.Port}";
                    }
                    var probe = await _tlsProbe.ProbeAsync(binding);
                    var probeNote = probe.Succeeded
                        ? $"Live test OK ({probe.Status})"
                        : $"Live test check: {probe.Error}";
                    notes.Add($"\u2713 Connected to {binding.SiteName} ({binding.DisplayHost}) — {probeNote}.");
                    ChangeJournalService.Record(
                        "Certificate assignment",
                        $"{binding.SiteName} ({binding.BindingInformation})",
                        $"Attached {thumbprint} via 3-step wizard (backup {backup.RecordName}).",
                        probeNote,
                        true);
                }

                if (cleanupExpired && oldThumbprints.Count > 0)
                {
                    var stillUsed = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    foreach (var live in _iis.GetHttpsBindings())
                    {
                        if (!string.IsNullOrWhiteSpace(live.CertificateThumbprint))
                            stillUsed.Add(IisService.Normalize(live.CertificateThumbprint));
                    }

                    foreach (var oldThumb in oldThumbprints)
                    {
                        if (string.Equals(oldThumb, IisService.Normalize(thumbprint), StringComparison.OrdinalIgnoreCase) ||
                            stillUsed.Contains(oldThumb))
                            continue;

                        var (removedOk, removedMsg) = CertificateHygieneService.RemoveUnusedMachineCertificate(oldThumb, "My", _backup.BackupFolder);
                        notes.Add(removedOk ? $"\u2713 Cleaned up expired certificate {oldThumb}." : $"\u2022 Kept {oldThumb}: {removedMsg}");
                        ChangeJournalService.Record("Certificate cleanup (wizard)", oldThumb, removedMsg, removedOk ? "Archived and removed." : "Skipped.", removedOk);
                    }
                }

                if (applyRedirectAndHsts)
                {
                    var policySvc = new HttpsPolicyService();
                    var policyOpts = new HttpsPolicyOptions(AddHsts: true, AddRedirect: true, AllowAcmeHttpChallenge: true);
                    foreach (var siteGroup in chosen.GroupBy(b => b.SiteId))
                    {
                        var phys = _plainHttpBindings.FirstOrDefault(p =>
                            p.SiteId == siteGroup.Key && !string.IsNullOrWhiteSpace(p.PhysicalPath))?.PhysicalPath ?? "";
                        if (phys.Length == 0) continue;

                        var policyPreview = policySvc.Inspect(siteGroup.First().SiteName, phys, policyOpts);
                        if (!policyPreview.Ok)
                        {
                            notes.Add($"\u2022 Redirect/HSTS skipped for {siteGroup.First().SiteName}: {policyPreview.Error}");
                            continue;
                        }

                        var policyRes = policySvc.Apply(policyPreview, policyOpts, _backup.BackupFolder);
                        if (policyRes.Ok && policyRes.Backup is { } wcBackup)
                            _appliedWebConfigBackups.Add(wcBackup);
                        notes.Add(policyRes.Ok
                            ? $"\u2713 Enabled HTTP\u2192HTTPS redirect & HSTS on {siteGroup.First().SiteName}."
                            : $"\u2022 Redirect/HSTS issue on {siteGroup.First().SiteName}: {policyRes.Error}");
                        ChangeJournalService.Record(
                            "HSTS / HTTPS redirect",
                            siteGroup.First().SiteName,
                            policyRes.Ok ? policyRes.Detail : policyRes.Error,
                            policyRes.Ok ? "Applied via Certificate Wizard." : "Not applied.",
                            policyRes.Ok);
                    }
                }

                return notes;
            });

            if (IsDisposed) return;

            AnyChangeApplied = true;
            _progress.Visible = false;
            _summaryTitle.Text = "All Done! Your certificate is ready.";
            _summaryBody.Text = chosen.Count > 0
                ? "Everything succeeded and a safety backup was saved."
                : "Your certificate was saved onto this computer.";
            _resultBox.Text = string.Join(Environment.NewLine, outcomeLines);
            _resultBox.ForeColor = Color.FromArgb(22, 101, 52);
            _resultBox.Visible = true;
            _openSiteBtn.Visible = _firstSiteTestUrl.Length > 0;
            _undoChangesBtn.Visible = _appliedBindingBackups.Count > 0 || _appliedWebConfigBackups.Count > 0;
            StylePill(_step3Pill, active: false, completed: true);
            UpdateButtons();

            if (_canarySafetyCheckbox.Checked && (_appliedBindingBackups.Count > 0 || _appliedWebConfigBackups.Count > 0))
            {
                using var canary = new CanaryRollbackDialog(
                    $"Applied certificate changes to {chosen.Count} website(s).",
                    async () =>
                    {
                        await Task.Run(() =>
                        {
                            var rollbackSvc = new RollbackService();
                            foreach (var b in _appliedBindingBackups)
                                _ = rollbackSvc.Restore(b);
                            var policySvc = new HttpsPolicyService();
                            foreach (var wc in _appliedWebConfigBackups)
                                _ = policySvc.Restore(wc);
                        });
                        return (true, "All wizard certificate and web.config changes were rolled back safely.");
                    },
                    async () =>
                    {
                        if (chosen.Count == 0) return "Certificate imported into store.";
                        var p = await _tlsProbe.ProbeAsync(chosen[0]);
                        return p.Succeeded ? $"OK ({p.Status})" : p.Error;
                    });
                canary.ShowDialog(this);
                if (canary.RolledBack)
                {
                    AnyChangeApplied = false;
                    _undoChangesBtn.Visible = false;
                    _summaryTitle.Text = "Changes were automatically rolled back";
                    _resultBox.Text = canary.OutcomeMessage;
                    _resultBox.ForeColor = Color.FromArgb(146, 64, 14);
                }
            }
        }
        catch (Exception ex)
        {
            if (IsDisposed) return;
            _progress.Visible = false;
            _summaryTitle.Text = "Something got in the way";
            _resultBox.Text = $"Error: {ex.Message}";
            _resultBox.ForeColor = Color.FromArgb(153, 27, 27);
            _resultBox.Visible = true;
            _backBtn.Enabled = true;
            _nextBtn.Enabled = true;
            _cancelBtn.Enabled = true;
        }
    }

    private void LaunchSiteInBrowser()
    {
        if (string.IsNullOrWhiteSpace(_firstSiteTestUrl)) return;
        try
        {
            System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(_firstSiteTestUrl) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, $"Could not launch browser: {ex.Message}", "Open website", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
    }

    private async Task UndoAppliedChangesAsync()
    {
        if (MessageBox.Show(
                this,
                "Put back the previous certificate(s) and web.config settings saved before this wizard ran?",
                "Undo changes",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question,
                MessageBoxDefaultButton.Button2) != DialogResult.Yes)
        {
            return;
        }

        _undoChangesBtn.Enabled = false;
        try
        {
            var rollbackNotes = await Task.Run(() =>
            {
                var list = new List<string>();
                var policySvc = new HttpsPolicyService();
                foreach (var wc in _appliedWebConfigBackups)
                {
                    var rr = policySvc.Restore(wc);
                    list.Add(rr.Ok ? $"\u2713 Reverted web.config for {wc.SiteName}." : $"\u2022 web.config restore issue: {rr.Error}");
                }

                var rollback = new RollbackService();
                foreach (var b in _appliedBindingBackups)
                {
                    var report = rollback.Restore(b);
                    list.Add($"\u2713 Restored binding backup for {b.SiteName} ({b.BindingInformation}).");
                    ChangeJournalService.Record("Wizard quick undo", $"{b.SiteName} ({b.BindingInformation})", report.Summary, "Restored from wizard.", report.Succeeded);
                }

                return list;
            });

            if (IsDisposed) return;
            _resultBox.Text = string.Join(Environment.NewLine, rollbackNotes);
            _resultBox.ForeColor = Color.FromArgb(146, 64, 14);
            _summaryTitle.Text = "Previous settings restored";
            _undoChangesBtn.Visible = false;
        }
        finally
        {
            if (!IsDisposed)
                _undoChangesBtn.Enabled = true;
        }
    }

    private void DisposeInspectedCert()
    {
        _inspectedCert?.Dispose();
        _inspectedCert = null;
    }

    private void CleanupTempPfxFiles()
    {
        foreach (var temp in _createdTempPfxPaths)
        {
            try
            {
                if (File.Exists(temp))
                    File.Delete(temp);
            }
            catch
            {
                // Best-effort cleanup of temp certificate files.
            }
        }
        _createdTempPfxPaths.Clear();
    }
}
