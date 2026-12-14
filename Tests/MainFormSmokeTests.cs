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

        var thread = new Thread(() =>
        {
            try
            {
                Application.EnableVisualStyles();
                using var form = new MainForm();
                var flags = BindingFlags.NonPublic | BindingFlags.Instance;
                form.GetType().GetField("_iisPreflightWarningShown", flags)?.SetValue(form, true);
                _ = form.Handle;

                var tabs = (TabControl)form.GetType().GetField("_tabs", flags)!.GetValue(form)!;
                foreach (TabPage page in tabs.TabPages)
                {
                    tabText.Add(page.Text);
                    tabControlCounts.Add(page.Controls.Count);
                }

                var findings = new List<HealthFinding>
                {
                    new() { Severity = "Critical", Category = "Missing certificate", Target = "Shop", Message = "No certificate." },
                    new() { Severity = "Info", Category = "No HTTPS binding", Target = "Dev", Message = "Plain HTTP only." }
                };
                using var dialog = new FindingsDialog(findings, 1, 0, (_, _) => { });
                _ = dialog.Handle;
                var grid = dialog.Controls.OfType<DataGridView>().First();
                findingRows = grid.Rows.Count;

                form.Close();
            }
            catch (Exception ex)
            {
                failure = ex;
            }
        });

        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        Assert.True(thread.Join(TimeSpan.FromSeconds(90)), "The window did not build in 90 seconds.");
        Assert.Null(failure);
        Assert.Equal(9, tabText.Count);
        Assert.All(tabControlCounts, count => Assert.True(count > 0, "A tab built with no controls."));
        Assert.Equal(2, findingRows);
    }
}
