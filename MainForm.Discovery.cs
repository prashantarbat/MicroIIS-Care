using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;
using MicronIISSSLManager.UI;

namespace MicronIISSSLManager;

public sealed partial class MainForm
{
    private readonly ToolTip _toolTip = new();
    private IReadOnlyList<HttpSysSslMapping> _rawMappings = Array.Empty<HttpSysSslMapping>();
    private int _latestPatchMissingCount;
    private IReadOnlyList<PlainHttpBinding> _plainHttpRows = Array.Empty<PlainHttpBinding>();
    private IReadOnlyList<string> _dataWarnings = Array.Empty<string>();

    private sealed record DiscoveryResult(
        IReadOnlyList<BindingRecord> Bindings,
        IReadOnlyList<PlainHttpBinding> PlainHttpBindings,
        IReadOnlyList<CertificateRecord> Certificates,
        HttpSysSslDiscovery Mappings,
        IReadOnlyList<BindingBackupRecord> Backups,
        IReadOnlyList<CcsBackupRecord> CcsSnapshots,
        IReadOnlyList<CcsFileBackupRecord> CcsFileBackups,
        CcsState Ccs,
        IReadOnlyList<CcsCertificateFile> CcsFiles,
        IReadOnlyList<CcsBindingResolution> CcsRows,
        RenewalHandoffInventory Handoff,
        IReadOnlyList<string> HealthFindings,
        IReadOnlyList<string> DataWarnings,
        string IisError,
        string CertificateError);

    private async void RefreshData()
    {
        if (_refreshing || _ccsBusy)
        {
            _refreshPending = true;
            return;
        }

        _demoMode = false;

        if (!CheckIisBeforeRefresh()) return;

        _refreshing = true;
        UpdateActionButtons();

        try
        {
            do
            {
                _refreshPending = false;
                await RunDiscoveryAsync();
            }
            while (_refreshPending && !IsDisposed);
        }
        finally
        {
            _refreshing = false;
            if (!IsDisposed) UpdateActionButtons();
        }
    }

    private bool CheckIisBeforeRefresh()
    {
        var check = IisInstallationService.Check();
        _iisInstallationStatus = check.Status;
        if (check.Status == IisInstallationStatus.Installed)
            return true;

        _hasCompletedDiscovery = true;
        _iisDiscoveryAvailable = false;
        _certificateInventoryAvailable = false;
        UpdateActionButtons();

        if (check.Status == IisInstallationStatus.NotInstalled)
        {
            _status.Text = "IIS (the web server program) is not installed on this computer.";
            if (!_iisPreflightWarningShown)
            {
                MessageBox.Show(
                    this,
                    $"{check.Detail}{Environment.NewLine}{Environment.NewLine}" +
                    "MICRO-ISS-Manager needs IIS (the web server program) to look at your websites. " +
                    "Install IIS, then click 'Check again' to continue.",
                    "IIS is not installed",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Warning);
                _iisPreflightWarningShown = true;
            }
            return false;
        }

        _status.Text = "Could not confirm IIS is installed. MICRO will try to look at your websites anyway.";
        if (!_iisPreflightWarningShown)
        {
            MessageBox.Show(
                this,
                $"{check.Detail}{Environment.NewLine}{Environment.NewLine}" +
                "MICRO-ISS-Manager will attempt IIS discovery. If it fails, verify the IIS Web Server role, management components, and access permissions.",
                "Could not confirm IIS installation",
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning);
            _iisPreflightWarningShown = true;
        }
        return true;
    }

    private async Task RunDiscoveryAsync()
    {
        _status.Text = "Looking at your websites and certificates. Please wait…";

        try
        {
            var settings = _settings;
            var discovery = await Task.Run(() => Discover(settings));
            if (IsDisposed) return;

            ReapplyProbeCache(discovery.Bindings);

            var rows = SslMappingReconciler.Reconcile(
                discovery.Bindings,
                discovery.Mappings,
                iisInventoryAvailable: discovery.IisError.Length == 0);

            var hygiene = CertificateHygieneService.Analyze(
                discovery.Certificates,
                discovery.Bindings,
                discovery.Mappings,
                DateTime.Now);

            BackupService.EvaluateHealth(discovery.Backups, discovery.CcsFileBackups);

            _bindingRows = discovery.Bindings;
            _plainHttpRows = discovery.PlainHttpBindings;
            _certRows = hygiene;
            _mappingRows = rows;
            _rawMappings = discovery.Mappings.Mappings;
            _httpSysLatest = discovery.Mappings;
            _iisDiscoveryAvailable = discovery.IisError.Length == 0;
            if (_iisDiscoveryAvailable)
                _iisInstallationStatus = IisInstallationStatus.Installed;
            _certificateInventoryAvailable = discovery.CertificateError.Length == 0;
            _ccsLatest = discovery.Ccs;
            _ccsRows = discovery.CcsRows;
            _ccsFileRows = discovery.CcsFiles;
            _handoffInventory = discovery.Handoff;
            _backupRows = discovery.Backups;
            _ccsSnapshotRows = discovery.CcsSnapshots;
            _ccsFileBackupRows = discovery.CcsFileBackups;
            _dataWarnings = discovery.DataWarnings;
            _coverageRows = HttpsCoverageService.Describe(discovery.Bindings, discovery.PlainHttpBindings);
            ReapplyCoverageChecks();
            RefreshHealthFindings();
            _hasCompletedDiscovery = true;

            ApplyBindingsFilter();
            ApplyCertificatesFilter();
            ApplyMappingsFilter();
            GridHelper.Bind(_ccsBindings, discovery.CcsRows);
            ApplyCcsFilesFilter();
            GridHelper.Bind(_backups, discovery.Backups);
            GridHelper.Bind(_ccsSnapshots, discovery.CcsSnapshots);
            GridHelper.Bind(_ccsFileBackups, discovery.CcsFileBackups);
            ApplyBackupColumns();
            UpdateBackupsLayoutVisibility();
            GridHelper.Bind(_handoffGrid, discovery.Handoff.Files);
            ApplyRenewalColumns();
            ApplyCoverageFilter();
            _coverageState.Text = HttpsCoverageService.Summarize(_coverageRows);
            _toolTip.SetToolTip(_coverageState, _coverageState.Text);

            _ccsStatus.Text = DescribeCcsPlain(discovery.Ccs, discovery.CcsFiles, discovery.CcsRows);
            _toolTip.SetToolTip(_ccsStatus, _ccsStatus.Text);

            _handoffCaption.Text = discovery.Handoff.FolderExists
                ? $"New certificate files folder ({discovery.Handoff.Folder}): {discovery.Handoff.Files.Count} file(s), {discovery.Handoff.Files.Count(f => f.Usable)} ready to use"
                : discovery.Handoff.Error;

            UpdateRenewalPosture(discovery.Bindings, discovery.CcsRows, discovery.CcsFiles, discovery.Handoff);
        UpdateRenewalsLayoutVisibility();

            _mappingState.Text = DescribeMappings(discovery);
            _toolTip.SetToolTip(_mappingState, _mappingState.Text);

            _status.Text = Summarize(discovery, rows);
            if (!_demoMode && _iisDiscoveryAvailable)
                UpdateLastCheckDelta(discovery);
            if (_resumeState is not null && !_resumeApplied)
                ApplyResumeState();
            UpdateActionButtons();
        }
        catch (Exception ex)
        {
            if (IsDisposed) return;
            _hasCompletedDiscovery = true;
            _iisDiscoveryAvailable = false;
            _certificateInventoryAvailable = false;
            _mappingState.Text = $"Could not look at the websites: {ex.Message}";
            MessageBox.Show(this, ex.Message, "Discovery error", MessageBoxButtons.OK, MessageBoxIcon.Error);
            _status.Text = "Could not look at your websites. Check that IIS is installed, then run as admin.";
            UpdateActionButtons();
        }
    }

    private DiscoveryResult Discover(AppSettings settings)
    {
        var dataWarnings = new List<string>();
        if (_settingsLoadWarning.Length > 0)
            dataWarnings.Add(_settingsLoadWarning);

        IReadOnlyList<BindingRecord> bindings = Array.Empty<BindingRecord>();
        IReadOnlyList<PlainHttpBinding> plainHttp = Array.Empty<PlainHttpBinding>();
        IReadOnlyList<CertificateRecord> certificates = Array.Empty<CertificateRecord>();
        var iisError = "";
        var certificateError = "";

        try { bindings = _iis.GetHttpsBindings(settings.RenewalWindowDays); }
        catch (Exception ex) { iisError = ex.Message; }
        if (iisError.Length == 0)
        {
            try { plainHttp = _iis.GetPlainHttpBindings(); }
            catch (Exception ex) { dataWarnings.Add($"Plain HTTP binding discovery failed: {ex.Message}"); }
        }
        if (iisError.Length > 0)
            dataWarnings.Add($"IIS discovery failed: {iisError}");

        try { certificates = _certs.GetMachineCertificates(); }
        catch (Exception ex) { certificateError = ex.Message; }
        if (certificateError.Length > 0)
            dataWarnings.Add($"Certificate inventory failed: {certificateError}");

        IReadOnlyList<BindingBackupRecord> backups = Array.Empty<BindingBackupRecord>();
        IReadOnlyList<CcsBackupRecord> ccsSnapshots = Array.Empty<CcsBackupRecord>();
        IReadOnlyList<CcsFileBackupRecord> ccsFileBackups = Array.Empty<CcsFileBackupRecord>();
        try
        {
            backups = _backup.GetBackups(out var bindingBackupWarnings);
            dataWarnings.AddRange(bindingBackupWarnings);
        }
        catch (Exception ex)
        {
            dataWarnings.Add($"Binding backups could not be read: {ex.Message}");
        }
        try
        {
            ccsSnapshots = _backup.GetCcsSnapshots(out var ccsSnapshotWarnings);
            dataWarnings.AddRange(ccsSnapshotWarnings);
        }
        catch (Exception ex)
        {
            dataWarnings.Add($"Saved shared folder settings could not be read: {ex.Message}");
        }
        try
        {
            ccsFileBackups = _backup.GetCcsFileBackups(out var ccsFileBackupWarnings);
            dataWarnings.AddRange(ccsFileBackupWarnings);
        }
        catch (Exception ex)
        {
            dataWarnings.Add($"CCS file backups could not be read: {ex.Message}");
        }

        var ccs = new CcsState { Availability = CcsAvailability.Unconfirmed, Detail = "The shared folder state was not read." };
        IReadOnlyList<CcsCertificateFile> ccsFiles = Array.Empty<CcsCertificateFile>();
        IReadOnlyList<CcsBindingResolution> ccsRows = Array.Empty<CcsBindingResolution>();

        try
        {
            ccs = _ccs.ReadState();
            if (ccs.StoreReadable)
            {
                var storeFilesError = "";
                ccsFiles = _ccs.ReadStoreFiles(ccs.StorePath, out storeFilesError);
                if (storeFilesError.Length > 0)
                    dataWarnings.Add(storeFilesError);
            }
            ccsRows = _ccs.ResolveBindings(bindings, ccsFiles, ccs);
        }
        catch (Exception ex)
        {
            ccs = new CcsState { Availability = CcsAvailability.Unconfirmed, Detail = $"CCS inspection failed: {ex.Message}" };
            dataWarnings.Add(ccs.Detail);
        }

        var httpSys = _httpSys.GetSslMappings();
        if (!httpSys.Succeeded)
            dataWarnings.Add($"The Windows address list could not be read: {httpSys.Error}");
        dataWarnings.AddRange(httpSys.Warnings.Select(warning => $"HTTP.sys discovery warning: {warning}"));

        var handoff = _renewalHandoff.Read(settings.HandoffFolder);
        var findings = iisError.Length == 0
            ? IisService.AnalyzeBindingHealth(bindings, httpSys, ccs, ccsRows)
            : Array.Empty<string>();
        if (iisError.Length == 0 && plainHttp.Count > 0)
            findings = findings
                .Concat(HttpsCoverageService.Analyze(bindings, plainHttp).Select(f => f.Message))
                .ToList();
        dataWarnings.AddRange(ccs.Warnings.Select(warning => $"CCS discovery warning: {warning}"));

        return new DiscoveryResult(
            bindings, plainHttp, certificates, httpSys, backups, ccsSnapshots, ccsFileBackups,
            ccs, ccsFiles, ccsRows, handoff, findings, dataWarnings, iisError, certificateError);
    }

    private void SaveFilterPreferences()
    {
        var updated = (_settings with
        {
            HideDevHttpSysPorts = _hideDevHttpSys.Checked,
            HttpSysIssuesOnly = _httpSysIssuesOnly.Checked,
            UnusedExpiredCertsOnly = _certUnusedOnly.Checked
        }).Normalized();
        var save = _settingsService.Save(updated);
        _settings = updated;
        if (!save.Ok)
            _status.Text = save.Error;
    }

    private void ApplyBindingsFilter()
    {
        var q = _bindFilter.Text;
        var filtered = _bindingRows.Where(b =>
            GridHelper.MatchesAny(q, b.SiteName, b.BindingInformation, b.HostName, b.CertificateThumbprint, b.CertificateSubject,
                b.CertificateStatus, PlainCertificateStatus(b.CertificateStatus), b.LiveTls, PlainTlsResult(b.LiveTls), b.SslMode));
        GridHelper.Bind(_bindings, filtered);
        ApplyBindingColumns();
    }

    private void ApplyCertificatesFilter()
    {
        var q = _certFilter.Text;
        var filtered = _certRows.Where(c =>
            (!_certUnusedOnly.Checked || c.CanRemove || c.IsExpired) &&
            GridHelper.MatchesAny(q, c.Subject, c.DnsNames, c.Thumbprint, c.Issuer, c.Usage, PlainUsage(c.Usage), c.UsedBy));
        GridHelper.Bind(_certificates, filtered);
        ApplyCertificateColumns();
    }

    private void ApplyMappingsFilter()
    {
        var q = _mapFilter.Text;
        var filtered = _mappingRows.Where(m =>
            (!_hideDevHttpSys.Checked || !SslMappingReconciler.IsDevNoise(m)) &&
            (!_httpSysIssuesOnly.Checked || SslMappingReconciler.IsIssue(m)) &&
            GridHelper.MatchesAny(q, m.Endpoint, m.EndpointType, m.IisBinding, m.ServedCertificate, m.Status,
                PlainMappingStatus(m.Status), m.SslMode, PlainSslMode(m.SslMode)));
        GridHelper.Bind(_mappings, filtered);
        ApplyMappingColumns();
    }

    private void ApplyCoverageFilter()
    {
        var q = _coverageFilter.Text;
        var filtered = _coverageRows.Where(r =>
            GridHelper.MatchesAny(q, r.SiteName, r.Endpoint, r.HostName, r.Port.ToString(), r.Https, r.Assessment,
                PlainAssessment(r.Assessment), r.LiveCheck, PlainLiveCheck(r.LiveCheck)));
        GridHelper.Bind(_plainHttpGrid, filtered);
        ApplyCoverageColumns();
    }

    private void ApplyCcsFilesFilter()
    {
        var q = _ccsFileFilter.Text;
        var filtered = _ccsFileRows.Where(f =>
            GridHelper.MatchesAny(q, f.FileName, f.Subject, f.DnsNames, f.Thumbprint, f.Naming, f.Status));
        GridHelper.Bind(_ccsFiles, filtered);
        ApplyCcsColumns();
    }

    private void ApplyRenewalFilter()
    {
        var q = _renewalFilter.Text;
        var filtered = _renewalRows.Where(r =>
            GridHelper.MatchesAny(q, r.SiteName, r.BindingInformation, r.HostName, r.ServedBy, r.Certificate, r.Verdict, r.Handoff));
        GridHelper.Bind(_renewal, filtered);
        ApplyRenewalColumns();
    }

    private void ReapplyProbeCache(IReadOnlyList<BindingRecord> bindings)
    {
        foreach (var b in bindings)
        {
            if (!_probeCache.TryGetValue(BindingIdentity(b), out var cached))
                continue;

            ApplyProbeResult(b, cached.Result, cached.ProbedAt);
            if (!string.Equals(IisService.Normalize(b.CertificateThumbprint), IisService.Normalize(cached.ExpectedThumbprint), StringComparison.Ordinal))
                b.LiveTls += " [stale: IIS binding changed]";
        }
    }

    private void VerifyTlsAll() => RunVerifyTls(_bindingRows.ToList());

    private void VerifySelectedBinding()
    {
        if (SelectedBinding() is not { } binding)
        {
            Notify("Select an HTTPS binding in the HTTPS Bindings tab first.", "Nothing selected");
            return;
        }
        RunVerifyTls([binding]);
    }

    private async void RunVerifyTls(IReadOnlyList<BindingRecord> targets)
    {
        if (_probing) return;
        if (targets.Count == 0)
        {
            Notify("Refresh first: there are no discovered HTTPS bindings to verify.", "Nothing to verify");
            return;
        }

        _probing = true;
        UpdateActionButtons();
        _status.Text = $"Testing {targets.Count} website(s) now. Please wait…";

        try
        {
            var results = await Task.Run(() => ProbeAllAsync(targets));
            if (IsDisposed) return;

            var now = DateTime.Now;
            var byBinding = results
                .GroupBy(r => BindingIdentity(r.Binding))
                .ToDictionary(group => group.Key, group => group.First());

            var applied = 0;
            foreach (var row in _bindingRows)
            {
                if (!byBinding.TryGetValue(BindingIdentity(row), out var entry))
                    continue;

                _probeCache[BindingIdentity(row)] = (entry.Result, row.CertificateThumbprint, now);
                ApplyProbeResult(row, entry.Result, now);
                applied++;
            }

            ApplyBindingsFilter();
            RefreshHealthFindings();
            if (!_ccsBusy)
                UpdateRenewalPosture();
            else
                UpdateDashboard();

            var failed = results.Count(r => !r.Result.Succeeded);
            var status = $"Test finished: {results.Count - failed} of {results.Count} website(s) answered, {failed} did not.";
            if (applied < results.Count)
                status += $" {results.Count - applied} result(s) were skipped because the website changed during the test.";

            _status.Text = status;
        }
        catch (Exception ex)
        {
            if (IsDisposed) return;
            MessageBox.Show(this, ex.Message, "TLS verification failed", MessageBoxButtons.OK, MessageBoxIcon.Error);
            _status.Text = "The website test could not run.";
        }
        finally
        {
            _probing = false;
            if (!IsDisposed) UpdateActionButtons();
        }
    }

    private async Task<List<(BindingRecord Binding, TlsProbeResult Result)>> ProbeAllAsync(IReadOnlyList<BindingRecord> bindings)
    {
        using var gate = new SemaphoreSlim(8);
        var tasks = bindings.Select(async binding =>
        {
            await gate.WaitAsync();
            try { return (binding, await _tlsProbe.ProbeAsync(binding)); }
            finally { gate.Release(); }
        });
        return (await Task.WhenAll(tasks)).ToList();
    }

    private static string BindingIdentity(BindingRecord binding) =>
        $"{binding.SiteId}|{binding.BindingInformation}";

    private static void ApplyProbeResult(BindingRecord binding, TlsProbeResult result, DateTime probedAt)
    {
        binding.LiveTlsProbedAt = probedAt;
        binding.LiveTlsThumbprint = result.ServedThumbprint;
        binding.LiveTlsVersion = result.TlsVersion;
        binding.LiveTlsIssuer = result.ServedIssuer;

        if (!result.Succeeded)
        {
            binding.LiveTls = $"Failed — {result.Error}";
            binding.LiveTlsServed = "";
            binding.LiveTlsHostMatch = "";
            binding.LiveTlsChainStatus = "";
            binding.LiveTlsExpiry = "";
            return;
        }

        binding.LiveTls = $"{result.Status} ({result.TlsVersion})";
        binding.LiveTlsServed = result.ServedDisplay;
        binding.LiveTlsHostMatch = result.HostNameMatch;
        binding.LiveTlsChainStatus = result.ChainStatus;
        binding.LiveTlsExpiry = result.Expiry;
    }

    private void UpdateRenewalPosture() =>
        UpdateRenewalPosture(_bindingRows, _ccsRows, _ccsFileRows, _handoffInventory);

    private void UpdateRenewalPosture(
        IReadOnlyList<BindingRecord> bindings,
        IReadOnlyList<CcsBindingResolution> ccsRows,
        IReadOnlyList<CcsCertificateFile> ccsFiles,
        RenewalHandoffInventory handoff)
    {
        _renewalRows = RenewalService.Build(bindings, ccsRows, ccsFiles, DateTime.Now, _settings.RenewalWindowDays, handoff);
        ApplyRenewalFilter();
        _renewalState.Text = RenewalService.Describe(_renewalRows, _settings.RenewalWindowDays);
        _toolTip.SetToolTip(_renewalState, _renewalState.Text);
    }

    private void UpdateLastCheckDelta(DiscoveryResult discovery)
    {
        try
        {
            var appFolder = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "MICRON",
                "IIS-SSL-Manager");
            var latestPath = Path.Combine(appFolder, "last-check-state.json");
            var prevPath = Path.Combine(appFolder, "previous-check-state.json");

            var latestSvc = new BaselineService(latestPath);
            var (prevSnapshot, _) = latestSvc.Load();
            var currentSnapshot = latestSvc.Capture(
                discovery.Bindings,
                discovery.PlainHttpBindings,
                discovery.Mappings.Mappings,
                discovery.Ccs);

            if (prevSnapshot is not null)
            {
                var diff = latestSvc.Compare(
                    prevSnapshot,
                    discovery.Bindings,
                    discovery.PlainHttpBindings,
                    discovery.Mappings.Mappings,
                    discovery.Ccs);

                _lastCheckDeltaCount = diff.Rows.Count;
                _lastCheckDeltaText = diff.Rows.Count == 0
                    ? "No changes since your last check"
                    : $"{diff.Rows.Count} change(s) since your last check \u2014 View\u2026";
                _lastCheckPreviousPath = prevPath;
                if (diff.Rows.Count > 0)
                    _ = new BaselineService(prevPath).Save(prevSnapshot);
            }
            else
            {
                _lastCheckDeltaCount = 0;
                _lastCheckDeltaText = "First check recorded for change comparison";
                _lastCheckPreviousPath = "";
            }

            _ = latestSvc.Save(currentSnapshot);
            UpdateDashboard();
        }
        catch
        {
            // Non-fatal if %ProgramData% cannot be written.
        }
    }

    private void RefreshHealthFindings()
    {
        var combined = _iisDiscoveryAvailable
            ? IisService.AnalyzeDetailedHealth(_bindingRows, _httpSysLatest, _ccsLatest, _ccsRows).ToList()
            : new List<HealthFinding>();
        if (_iisDiscoveryAvailable)
            combined.AddRange(HttpsCoverageService.Analyze(_coverageRows));

        try
        {
            if (TlsHardeningService.Audit(new WindowsRegistryStore()) is { } hardening)
                combined.Add(hardening);
        }
        catch (Exception)
        {
            // A locked-down policy can block the registry read; the rest of the audit still runs.
        }

        try
        {
            if (_cisBenchmarks.Audit() is { } baseline)
                combined.Add(baseline);
        }
        catch (Exception)
        {
            // The checklist read must never hide the other findings.
        }

        try
        {
            var patch = _iisPatch.Check();
            _latestPatchMissingCount = patch.MissingCount;
            if (patch.NeedsPatch)
            {
                var missing = patch.Items
                    .Where(item => item.State == IisPatchState.MissingPatch)
                    .Select(item => item.Cve);
                combined.Add(new HealthFinding
                {
                    Severity = "Critical",
                    Category = "Missing IIS security patch",
                    Target = "IIS on this server",
                    Message = $"{patch.Headline} Missing fix: {string.Join(", ", missing)}. {patch.Advice}",
                    ActionLabel = "Check IIS security patches",
                    ActionKind = FindingActionKind.OpenIisPatchCheck
                });
            }
            else if (patch.NoFixCount > 0 && patch.IisInstalled)
            {
                combined.Add(new HealthFinding
                {
                    Severity = "Warning",
                    Category = "IIS security patch not available",
                    Target = "IIS on this server",
                    Message = patch.Headline + " " + patch.Advice,
                    ActionLabel = "Check IIS security patches",
                    ActionKind = FindingActionKind.OpenIisPatchCheck
                });
            }
            else if (patch.NeedsRestart)
            {
                combined.Add(new HealthFinding
                {
                    Severity = "Warning",
                    Category = "Restart needed for IIS security update",
                    Target = "Windows",
                    Message = patch.Headline + " " + patch.Advice,
                    ActionLabel = "Check IIS security patches",
                    ActionKind = FindingActionKind.OpenIisPatchCheck
                });
            }
        }
        catch (Exception)
        {
            // The patch check must never hide the other findings.
        }

        foreach (var pf in _protocolFindings.Values)
            combined.Add(pf);
        foreach (var warning in _dataWarnings)
        {
            combined.Add(new HealthFinding
            {
                Severity = "Warning",
                Category = "Incomplete inventory",
                Target = "Application data",
                Message = warning
            });
        }

        if (_iisDiscoveryAvailable)
        {
            var aclService = new PrivateKeyAclService();
            var stoppedPools = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var b in _bindingRows)
            {
                if (string.Equals(b.AppPoolState, "Stopped", StringComparison.OrdinalIgnoreCase) &&
                    !string.IsNullOrWhiteSpace(b.AppPoolName) &&
                    stoppedPools.Add(b.AppPoolName))
                {
                    combined.Add(new HealthFinding
                    {
                        Severity = "Warning",
                        Category = "Stopped IIS Application Pool",
                        Target = $"{b.SiteName} (Pool: {b.AppPoolName})",
                        Message = $"Website '{b.SiteName}' uses Application Pool '{b.AppPoolName}', which is currently Stopped. Visitors may see HTTP 503 Service Unavailable even if SSL is green.",
                        ActionLabel = "Restart website & AppPool",
                        ActionKind = FindingActionKind.RestartSiteAppPool,
                        SiteName = b.SiteName,
                        BindingInformation = b.BindingInformation
                    });
                }

                var thumb = IisService.Normalize(b.CertificateThumbprint);
                if (thumb.Length == 0)
                    continue;
                using var cert = IisService.FindCertificate(thumb, b.CertificateStore);
                if (cert is null || !cert.HasPrivateKey)
                    continue;
                var acl = aclService.Inspect(cert, b.AppPoolIdentity);
                if (!acl.IisReadable && !string.IsNullOrWhiteSpace(acl.KeyFilePath))
                {
                    combined.Add(new HealthFinding
                    {
                        Severity = "Critical",
                        Category = "Missing IIS Private Key Permission",
                        Target = $"{b.SiteName} ({b.BindingInformation})",
                        Message = $"Certificate {thumb} used by '{b.SiteName}' is missing read access for '{(string.IsNullOrWhiteSpace(b.AppPoolIdentity) ? "IIS_IUSRS/NETWORK SERVICE" : b.AppPoolIdentity)}' on private key file '{Path.GetFileName(acl.KeyFilePath)}'. HTTPS handshakes may fail.",
                        ActionLabel = "Grant IIS Read Permission",
                        ActionKind = FindingActionKind.RepairPrivateKeyAcl,
                        SiteName = b.SiteName,
                        BindingInformation = b.BindingInformation,
                        Thumbprint = thumb,
                        AppPoolAccount = b.AppPoolIdentity
                    });
                }
            }
        }

        var (suppressions, suppressionError) = _suppressionService.Load();
        FindingSuppressionService.Annotate(combined, suppressions, DateTime.UtcNow);
        if (suppressionError.Length > 0)
        {
            combined.Add(new HealthFinding
            {
                Severity = "Warning",
                Category = "Suppression file",
                Target = _suppressionService.FilePath,
                Message = suppressionError,
                ActionLabel = "Open the file location"
            });
        }

        _detailedFindings = combined;
        _healthFindings.Text = $"Problems ({combined.Count(f => !f.SuppressionActive)})";
        UpdateFindingsButtonStyle();
    }

    private void ShowHealthFindings()
    {
        using var dlg = new FindingsDialog(
            _detailedFindings,
            _bindingRows.Count,
            _rawMappings.Count,
            ExecuteFindingAction,
            SuppressFinding,
            RemoveSuppression);
        dlg.ShowDialog(this);
    }

    /// <summary>Saves an accepted risk for one finding and records it in the change journal.</summary>
    private void SuppressFinding(HealthFinding finding, string reason, DateTime reviewLocal)
    {
        // The review date covers the whole local day, so the finding returns the next day.
        var reviewUtc = DateTime.SpecifyKind(reviewLocal.Date, DateTimeKind.Local)
            .AddDays(1).AddTicks(-1).ToUniversalTime();

        var (ok, error) = _suppressionService.Add(finding, reason, reviewUtc, Environment.UserName);
        if (!ok)
        {
            MessageBox.Show(this, error, "Risk not accepted", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return;
        }

        ChangeJournalService.Record(
            "Finding accepted risk",
            $"{finding.Category} — {finding.Target}",
            reason,
            $"Hidden from the Overview queue until {reviewLocal:yyyy-MM-dd}.",
            true);

        RefreshHealthFindings();
        UpdateDashboard();
        _status.Text = $"Saved. MICRO will not show this problem again until {reviewLocal:yyyy-MM-dd}.";
    }

    /// <summary>Removes an accepted risk so the finding returns to the queue and the count.</summary>
    private void RemoveSuppression(HealthFinding finding)
    {
        var (ok, error) = _suppressionService.Remove(finding);
        if (!ok)
        {
            MessageBox.Show(this, error, "Acceptance not removed", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return;
        }

        ChangeJournalService.Record(
            "Finding acceptance removed",
            $"{finding.Category} — {finding.Target}",
            "Removed by the operator.",
            "The finding returns to the queue.",
            true);

        RefreshHealthFindings();
        UpdateDashboard();
        _status.Text = "Removed. The problem is back on your list.";
    }

    private void ExecuteFindingAction(HealthFinding finding, bool runRemediation)
    {
        switch (finding.ActionKind)
        {
            case FindingActionKind.AssignCertificate:
            case FindingActionKind.InspectBinding:
            case FindingActionKind.ProbeTls:
            case FindingActionKind.AuditTlsProtocols:
                _tabs.SelectedTab = _bindTab;
                if (!string.IsNullOrWhiteSpace(finding.BindingInformation))
                {
                    SelectRow(_bindings, (BindingRecord b) =>
                        string.Equals(b.SiteName, finding.SiteName, StringComparison.OrdinalIgnoreCase) &&
                        string.Equals(b.BindingInformation, finding.BindingInformation, StringComparison.OrdinalIgnoreCase));
                }
                if (runRemediation)
                {
                    if (finding.ActionKind == FindingActionKind.AssignCertificate) AssignSelected();
                    else if (finding.ActionKind == FindingActionKind.ProbeTls) VerifySelectedBinding();
                    else if (finding.ActionKind == FindingActionKind.AuditTlsProtocols) AuditSelectedBindingTls();
                    else InspectSelectedBindingCert();
                }
                break;

            case FindingActionKind.SyncHttpSys:
            case FindingActionKind.RemoveOrphanMapping:
                _tabs.SelectedTab = _mapTab;
                if (!string.IsNullOrWhiteSpace(finding.EndpointKey))
                {
                    SelectRow(_mappings, (SslMappingRow m) =>
                        string.Equals(m.Endpoint, finding.EndpointKey, StringComparison.OrdinalIgnoreCase));
                }
                if (runRemediation)
                {
                    if (finding.ActionKind == FindingActionKind.SyncHttpSys) SyncSelectedHttpSysMapping();
                    else DeleteSelectedOrphanMapping();
                }
                break;

            case FindingActionKind.OpenHttpCoverage:
                _tabs.SelectedTab = _coverageTab;
                SelectRow(_plainHttpGrid, (PlainHttpEndpointRow r) =>
                    string.Equals(r.SiteName, finding.SiteName, StringComparison.OrdinalIgnoreCase));
                break;

            case FindingActionKind.HardenTls:
                OpenTlsHardening();
                break;

            case FindingActionKind.OpenCisChecklist:
                OpenCisChecklist();
                break;

            case FindingActionKind.OpenIisPatchCheck:
                OpenIisPatchCheck();
                break;

            case FindingActionKind.RepairPrivateKeyAcl:
                if (!string.IsNullOrWhiteSpace(finding.Thumbprint))
                {
                    var (ok, msg) = PrivateKeyAclService.GrantIisReadAccessByThumbprint(
                        finding.Thumbprint,
                        "My",
                        string.IsNullOrWhiteSpace(finding.AppPoolAccount) ? null : finding.AppPoolAccount);
                    MessageBox.Show(this, msg, ok ? "Private key permission granted" : "Permission update failed", MessageBoxButtons.OK, ok ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
                    if (ok) RefreshData();
                }
                else
                {
                    _tabs.SelectedTab = _bindTab;
                }
                break;

            case FindingActionKind.RestartSiteAppPool:
                if (!string.IsNullOrWhiteSpace(finding.SiteName) && IsAdministrator())
                {
                    try
                    {
                        var restartMsg = _iis.RestartSite(0, finding.SiteName);
                        ChangeJournalService.Record("Restart website & AppPool", finding.SiteName, restartMsg, "Recovered stopped AppPool.", true);
                        MessageBox.Show(this, restartMsg, "Website restarted", MessageBoxButtons.OK, MessageBoxIcon.Information);
                        RefreshData();
                    }
                    catch (Exception ex)
                    {
                        MessageBox.Show(this, ex.Message, "Restart failed", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    }
                }
                else
                {
                    _tabs.SelectedTab = _bindTab;
                }
                break;

            case FindingActionKind.ConfigureCcs:
            case FindingActionKind.FixCcsStoreFile:
                _tabs.SelectedTab = _ccsTab;
                if (!string.IsNullOrWhiteSpace(finding.BindingInformation))
                {
                    SelectRow(_ccsBindings, (CcsBindingResolution r) =>
                        string.Equals(r.SiteName, finding.SiteName, StringComparison.OrdinalIgnoreCase) &&
                        string.Equals(r.BindingInformation, finding.BindingInformation, StringComparison.OrdinalIgnoreCase));
                }
                if (runRemediation && finding.ActionKind == FindingActionKind.ConfigureCcs)
                    EnableOrConfigureCcs();
                break;
        }
    }

    private void JumpFromBindingToMapping()
    {
        if (SelectedBinding() is not { } b) return;
        var key = SslMappingReconciler.ExpectedKey(b);
        _tabs.SelectedTab = _mapTab;
        SelectRow(_mappings, (SslMappingRow m) =>
            string.Equals(m.Endpoint, key, StringComparison.OrdinalIgnoreCase) ||
            m.IisBinding.Contains(b.SiteName, StringComparison.OrdinalIgnoreCase));
    }

    private void JumpFromBindingToCcs()
    {
        if (SelectedBinding() is not { } b) return;
        _tabs.SelectedTab = _ccsTab;
        SelectRow(_ccsBindings, (CcsBindingResolution r) =>
            string.Equals(r.SiteName, b.SiteName, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(r.BindingInformation, b.BindingInformation, StringComparison.OrdinalIgnoreCase));
    }

    private void JumpFromBindingToRenewal()
    {
        if (SelectedBinding() is not { } b) return;
        _tabs.SelectedTab = _renewalTab;
        SelectRow(_renewal, (RenewalRow r) =>
            string.Equals(r.SiteName, b.SiteName, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(r.BindingInformation, b.BindingInformation, StringComparison.OrdinalIgnoreCase));
    }

    private void JumpFromMappingToBinding()
    {
        if (_mappings.CurrentRow?.DataBoundItem is not SslMappingRow map) return;
        _tabs.SelectedTab = _bindTab;
        SelectRow(_bindings, (BindingRecord b) =>
            string.Equals(SslMappingReconciler.ExpectedKey(b), map.Endpoint, StringComparison.OrdinalIgnoreCase));
    }

    private void JumpFromRenewalToBinding()
    {
        if (_renewal.CurrentRow?.DataBoundItem is not RenewalRow ren) return;
        _tabs.SelectedTab = _bindTab;
        SelectRow(_bindings, (BindingRecord b) =>
            string.Equals(b.SiteName, ren.SiteName, StringComparison.OrdinalIgnoreCase) &&
            string.Equals(b.BindingInformation, ren.BindingInformation, StringComparison.OrdinalIgnoreCase));
    }

    private static void SelectRow<T>(DataGridView grid, Func<T, bool> predicate)
    {
        foreach (DataGridViewRow row in grid.Rows)
        {
            if (row.DataBoundItem is T item && predicate(item))
            {
                grid.ClearSelection();
                row.Selected = true;
                if (row.Cells.Count > 0)
                    grid.CurrentCell = row.Cells[0];
                grid.FirstDisplayedScrollingRowIndex = row.Index;
                return;
            }
        }
    }

    private static string DescribeMappings(DiscoveryResult discovery)
    {
        var httpSys = discovery.Mappings;
        if (!httpSys.Succeeded)
            return $"The Windows address list could not be read: {httpSys.Error}";

        var text = $"Windows has {httpSys.Mappings.Count} secure website address(es). MICRO compared them with {discovery.Bindings.Count} secure website address(es) in IIS.";
        if (discovery.IisError.Length > 0) text += $" The website list could not be read: {discovery.IisError}";
        if (httpSys.Warnings.Count > 0)
        {
            text += " " + string.Join(" ", httpSys.Warnings.Take(3));
            if (httpSys.Warnings.Count > 3) text += $" (+{httpSys.Warnings.Count - 3} more)";
        }
        return text;
    }

    private static string Summarize(DiscoveryResult discovery, IReadOnlyList<SslMappingRow> rows)
    {
        var text = $"Found {discovery.Bindings.Count} secure website(s) and {discovery.Certificates.Count} certificate(s).";
        if (discovery.Mappings.Succeeded)
        {
            var issues = rows.Count(SslMappingReconciler.IsIssue);
            text += issues > 0 ? $" {issues} thing(s) need a look." : " Everything looks fine.";
        }
        else
        {
            text += " One part of the server could not be read.";
        }

        if (discovery.IisError.Length > 0) text += " Your websites could not be read.";
        if (discovery.CertificateError.Length > 0) text += $" Your certificates could not be read: {discovery.CertificateError}";
        if (discovery.HealthFindings.Count > 0) text += $" {discovery.HealthFindings.Count} problem(s) found.";

        if (discovery.CcsRows.Count > 0)
            text += $" Shared certificate folder: {discovery.CcsRows.Count} website(s), {discovery.CcsRows.Count(r => !r.Ok)} not working.";
        else if (discovery.Ccs.Availability == CcsAvailability.Disabled)
            text += " Shared certificate folder is turned off.";

        if (discovery.DataWarnings.Count > 0)
            text += $" {discovery.DataWarnings.Count} part(s) could not be read. See 'Problems' for details.";

        return text;
    }
}
