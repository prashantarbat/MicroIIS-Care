using System.Reflection;
using System.Windows.Forms;
using MicronIISSSLManager;
using MicronIISSSLManager.Models;
using MicronIISSSLManager.UI;
using Xunit;

namespace MicronIISSSLManager.Tests;

/// <summary>
/// Builds the real window and the Findings dialog on an STA thread, off screen, and checks that
/// every tab and the dialog grid come up. The window is never shown, so no IIS discovery dialog runs.
/// </summary>
public sealed class MainFormSmokeTests
{
    [Fact]
    public void EveryTabAndTheFindingsDialogBuild()
    {
        Exception? failure = null;
        var tabText = new List<string>();
        var tabControlCounts = new List<int>();
        var findingRows = -1;

        var tempSettingsDir = Path.Combine(Path.GetTempPath(), $"microiis-smoke-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempSettingsDir);

        var thread = new Thread(() =>
        {
            try
            {
                Application.EnableVisualStyles();
                var settingsSvc = new MicronIISSSLManager.Services.AppSettingsService(Path.Combine(tempSettingsDir, "settings.json"));
                using var form = new MainForm(null, null, settingsSvc);
                Assert.Equal("0.1.0", MicronIISSSLManager.Services.AppInfo.Version);
                Assert.StartsWith("MicroIIS-Care — V0.1.0", form.Text, StringComparison.Ordinal);
                var flags = BindingFlags.NonPublic | BindingFlags.Instance;
                form.GetType().GetField("_iisPreflightWarningShown", flags)?.SetValue(form, true);
                _ = form.Handle;

                var tabs = (TabControl)form.GetType().GetField("_tabs", flags)!.GetValue(form)!;
                var navButtons = (Dictionary<TabPage, Button>)form.GetType().GetField("_navButtons", flags)!.GetValue(form)!;
                var tabFilters = (Dictionary<TabPage, TextBox>)form.GetType().GetField("_tabFilters", flags)!.GetValue(form)!;

                foreach (TabPage page in tabs.TabPages)
                {
                    tabText.Add(page.Text);
                    tabControlCounts.Add(page.Controls.Count);
                    Assert.True(navButtons.ContainsKey(page), $"Sidebar nav button missing for tab '{page.Text}'.");
                }

                Assert.Equal(7, tabFilters.Count);
                var onClick = typeof(Control).GetMethod("OnClick", BindingFlags.Instance | BindingFlags.NonPublic)!;
                foreach (var page in tabs.TabPages.Cast<TabPage>())
                {
                    onClick.Invoke(navButtons[page], [EventArgs.Empty]);
                    Assert.Equal(page, tabs.SelectedTab);
                    Assert.Equal(Color.FromArgb(219, 234, 254), navButtons[page].BackColor);
                }

                form.PerformLayout();
                var helpButton = form.Controls.Find("SidebarHelpButton", searchAllChildren: true).Single();
                var setupButton = form.Controls.Find("SidebarSetupButton", searchAllChildren: true).Single();
                var cisButton = form.Controls.Find("TopCisChecklistButton", searchAllChildren: true).Single();
                Assert.Equal("CIS IIS Checklist…", cisButton.Text);
                Assert.True(helpButton.Width > 50 && helpButton.Height >= 30);
                Assert.True(setupButton.Width > 50 && setupButton.Height >= 30);
                Assert.Equal(setupButton.Top, helpButton.Top);
                Assert.True(helpButton.Left >= setupButton.Right, "Help button should sit beside Setup Check without wrapping.");
                Assert.True(helpButton.Bottom <= helpButton.Parent!.ClientSize.Height, "Help button must not be clipped vertically.");

                var findings = new List<HealthFinding>
                {
                    new() { Severity = "Critical", Category = "Missing certificate", Target = "Shop", Message = "No certificate." },
                    new() { Severity = "Info", Category = "No HTTPS binding", Target = "Dev", Message = "Plain HTTP only." }
                };
                using var dialog = new FindingsDialog(findings, 1, 0, (_, _) => { });
                _ = dialog.Handle;
                var grid = dialog.Controls.OfType<DataGridView>().First();
                findingRows = grid.Rows.Count;

                using var assistant = new GuidedSslAssistantDialog(
                    [new BindingRecord { SiteName = "Shop", BindingInformation = "*:443:shop.example", HostName = "shop.example", Port = 443, CertificateStatus = "Expired", CertificateExpiry = "2025-01-01" }],
                    iisAvailable: true);
                _ = assistant.Handle;
                var assistantGrid = assistant.Controls.OfType<DataGridView>().First();
                Assert.Equal(1, assistantGrid.Rows.Count);

                using var cisDialog = new CisBenchmarkDialog(isAdministrator: false, backupFolder: Path.GetTempPath(), (_, _, _, _, _) => { });
                _ = cisDialog.Handle;
                Assert.True(cisDialog.Controls.OfType<DataGridView>().Any());

                var patchSvc = new MicronIISSSLManager.Services.IisPatchService();
                using var patchDialog = new IisPatchCheckDialog(patchSvc, new IisPatchCheckResult { WindowsText = "Windows Test", Headline = "OK" });
                _ = patchDialog.Handle;
                Assert.True(patchDialog.Controls.OfType<DataGridView>().Any());

                using var schedDialog = new ScheduledAuditDialog(isAdministrator: false);
                _ = schedDialog.Handle;

                using var addBind = new AddBindingDialog(["Default Web Site"], "Default Web Site");
                _ = addBind.Handle;
                Assert.True(addBind.LaunchCertificateWizard);

                using var certDetails = new CertificateDetailsDialog(new MicronIISSSLManager.Services.CertificateDetails(
                    "LocalMachine\\My", "CN=shop.example", "CN=Test CA", "AABB", "01",
                    "2026-01-01", "2027-01-01", "SHA256", "RSA 2048", "Yes", "KeyEncipherment",
                    "ServerAuth", ["shop.example"], ["CN=shop.example"], "OK", Array.Empty<string>()));
                _ = certDetails.Handle;

                using var selfSigned = new SelfSignedCertDialog("app.internal.local");
                _ = selfSigned.Handle;
                Assert.Equal("app.internal.local", selfSigned.BuildOptions().CommonName);

                using var easyWizard = new EasyCertificateWizardDialog(
                    new MicronIISSSLManager.Services.IisService(),
                    new MicronIISSSLManager.Services.TlsProbeService(),
                    new MicronIISSSLManager.Services.BackupService(),
                    [new BindingRecord { SiteName = "Shop", BindingInformation = "*:443:shop.example", HostName = "shop.example", Port = 443 }],
                    isAdministrator: false);
                _ = easyWizard.Handle;
                Assert.False(easyWizard.AnyChangeApplied);

                using var safetyPack = new ServerSafetyPresetDialog(
                    isAdministrator: false,
                    backupFolder: Path.GetTempPath(),
                    (_, _, _, _, _) => { });
                _ = safetyPack.Handle;

                using var reachDlg = new ExternalReachabilityDialog(
                    [new BindingRecord { SiteName = "Shop", BindingInformation = "*:443:shop.example", HostName = "shop.example", Port = 443 }]);
                _ = reachDlg.Handle;

                using var acmeDlg = new AcmeCertificateDialog(
                    new MicronIISSSLManager.Services.IisService(),
                    new MicronIISSSLManager.Services.TlsProbeService(),
                    new MicronIISSSLManager.Services.BackupService(),
                    [new BindingRecord { SiteName = "Shop", BindingInformation = "*:443:shop.example", HostName = "shop.example", Port = 443 }],
                    [],
                    isAdministrator: false);
                _ = acmeDlg.Handle;

                using var paletteDlg = new CommandPaletteDialog(
                    [new QuickCommand("Test Command", "Test", "sample", () => { })]);
                _ = paletteDlg.Handle;

                using var farmDriftDlg = new FarmDriftDialog(
                    new MicronIISSSLManager.Services.FarmInventoryService(),
                    [new MicronIISSSLManager.Services.FarmInventoryService.FarmDriftTarget(
                        "HOST:shop.example|443", "Shop", "shop.example", "*:443:shop.example",
                        "WEB01", "AAAA", "2027-01-01", "WEB02", "Shop", "*:443:shop.example", "BBBB", "SNI", false, "Update IIS binding")],
                    ["WEB01", "WEB02"],
                    new MicronIISSSLManager.Services.IisService(),
                    new MicronIISSSLManager.Services.BackupService(),
                    new CcsState());
                _ = farmDriftDlg.Handle;

                using var welcomeDlg = new WelcomeDialog();
                _ = welcomeDlg.Handle;

                using var settingsDlg = new SettingsDialog(new MicronIISSSLManager.Services.AppSettings());
                _ = settingsDlg.Handle;

                using var aboutDlg = new AboutDialog(new MicronIISSSLManager.Services.AppSettings(), isAdministrator: false);
                _ = aboutDlg.Handle;
                Assert.Contains("MicroIIS-Care", aboutDlg.Text, StringComparison.Ordinal);

                using var helpDlg = new HelpDialog(new MicronIISSSLManager.Services.AppSettings());
                _ = helpDlg.Handle;
                Assert.Contains("MicroIIS-Care", helpDlg.Text, StringComparison.Ordinal);

                using var batchFixDlg = new BatchFixWizardDialog(
                    false,
                    new MicronIISSSLManager.Services.IisService(),
                    new MicronIISSSLManager.Services.BackupService(),
                    [], [], [], [], null, 95);
                _ = batchFixDlg.Handle;

                using var canaryDlg = new CanaryRollbackDialog("Smoke check", () => Task.FromResult((true, "OK")), countdownSeconds: 30);
                _ = canaryDlg.Handle;

                using var restoreSnapDlg = new SiteSnapshotRestoreDialog(new MicronIISSSLManager.Services.BackupService(), isAdministrator: false);
                _ = restoreSnapDlg.Handle;

                using var logViewerDlg = new AppLogViewerDialog();
                _ = logViewerDlg.Handle;

                using var roadmapDlg = new ExpiryRoadmapDialog([
                    new RenewalRow { SiteName = "Shop", HostName = "shop.example", SortRank = 1, SortDays = 14 }
                ]);
                _ = roadmapDlg.Handle;

                using var partialChainDetails = new CertificateDetailsDialog(new MicronIISSSLManager.Services.CertificateDetails(
                    "LocalMachine\\My", "CN=shop.example", "CN=Test Int CA", "CCDD", "02",
                    "2026-01-01", "2027-01-01", "SHA256", "RSA 2048", "Yes", "KeyEncipherment",
                    "ServerAuth", ["shop.example"], ["CN=shop.example"], "PartialChain (offline)", ["Chain incomplete: PartialChain"]));
                _ = partialChainDetails.Handle;
                Assert.Contains(
                    partialChainDetails.Controls.Cast<Control>().SelectMany(c => new[] { c }.Concat(c.Controls.Cast<Control>())).OfType<Button>(),
                    b => b.Text.Contains("Intermediate CA", StringComparison.Ordinal));

                var demoModeField = form.GetType().GetField("_demoMode", flags)!;
                var bindingRowsField = form.GetType().GetField("_bindingRows", flags)!;
                var toggleDemo = form.GetType().GetMethod("ToggleDemoMode", flags)!;
                Assert.False((bool)demoModeField.GetValue(form)!);
                toggleDemo.Invoke(form, null);
                Assert.True((bool)demoModeField.GetValue(form)!);
                Assert.Equal(3, ((IReadOnlyList<BindingRecord>)bindingRowsField.GetValue(form)!).Count);
                toggleDemo.Invoke(form, null);
                Assert.False((bool)demoModeField.GetValue(form)!);

                var easyModeField = form.GetType().GetField("_easyMode", flags)!;
                var viewModeBtn = (Button)form.GetType().GetField("_viewModeBtn", flags)!.GetValue(form)!;
                var easyWizardBtn = (Button)form.GetType().GetField("_easyWizardBtn", flags)!.GetValue(form)!;

                Assert.True((bool)easyModeField.GetValue(form)!);
                Assert.Equal("IT Pro View", viewModeBtn.Text);
                Assert.Equal("Add certificate…", easyWizardBtn.Text);

                var toggleViewMode = form.GetType().GetMethod("ToggleViewMode", flags)!;
                toggleViewMode.Invoke(form, null);
                Assert.False((bool)easyModeField.GetValue(form)!);
                Assert.Equal("Simple View", viewModeBtn.Text);

                toggleViewMode.Invoke(form, null);
                Assert.True((bool)easyModeField.GetValue(form)!);
                Assert.Equal("IT Pro View", viewModeBtn.Text);

                form.Close();
            }
            catch (Exception ex)
            {
                failure = ex;
            }
        });

        try
        {
            thread.SetApartmentState(ApartmentState.STA);
            thread.Start();
            Assert.True(thread.Join(TimeSpan.FromSeconds(90)), "The window did not build in 90 seconds.");
            Assert.Null(failure);
            Assert.Equal(9, tabText.Count);
            Assert.All(tabControlCounts, count => Assert.True(count > 0, "A tab built with no controls."));
            Assert.Equal(2, findingRows);
        }
        finally
        {
            if (Directory.Exists(tempSettingsDir))
                Directory.Delete(tempSettingsDir, recursive: true);
        }
    }
}
