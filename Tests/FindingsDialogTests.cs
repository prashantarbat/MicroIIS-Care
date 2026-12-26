using System.Reflection;
using System.Windows.Forms;
using MicronIISSSLManager.Models;
using MicronIISSSLManager.UI;
using Xunit;

namespace MicronIISSSLManager.Tests;

/// <summary>
/// The Findings dialog must not offer a quick fix for a row that only opens a tab.
/// </summary>
public sealed class FindingsDialogTests
{
    private const BindingFlags F = BindingFlags.NonPublic | BindingFlags.Instance;

    private static (bool FixVisible, string JumpText) ButtonsFor(HealthFinding finding)
    {
        (bool FixVisible, string JumpText) result = default;
        Exception? failure = null;

        var thread = new Thread(() =>
        {
            try
            {
                Application.EnableVisualStyles();
                using var dialog = new FindingsDialog(new[] { finding }, 1, 0, (_, _) => { });
                dialog.StartPosition = FormStartPosition.Manual;
                dialog.Location = new Point(-4000, -4000);
                dialog.ShowInTaskbar = false;
                dialog.Show();
                Application.DoEvents();

                var grid = (DataGridView)dialog.Controls.OfType<DataGridView>().First();
                grid.CurrentCell = grid.Rows[0].Cells[0];
                Application.DoEvents();

                var fix = (Button)dialog.GetType().GetField("_fixButton", F)!.GetValue(dialog)!;
                var jump = (Button)dialog.GetType().GetField("_jumpButton", F)!.GetValue(dialog)!;
                result = (fix.Visible, jump.Text);
            }
            catch (Exception ex)
            {
                failure = ex;
            }
        });

        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        Assert.True(thread.Join(TimeSpan.FromSeconds(60)), "The Findings dialog did not build in 60 seconds.");
        Assert.Null(failure);
        return result;
    }

    [Fact]
    public void GroupedPlainHttpFindingHidesTheQuickFix()
    {
        var finding = new HealthFinding
        {
            Severity = "Warning",
            Category = "Plain HTTP alongside HTTPS",
            Target = "Multiple websites",
            Message = "40 website(s) also serve plain HTTP next to HTTPS.",
            ActionLabel = "Open HTTP Coverage",
            ActionKind = FindingActionKind.OpenHttpCoverage
        };

        var (fixVisible, jumpText) = ButtonsFor(finding);

        Assert.False(fixVisible);
        Assert.Equal("Open HTTP Coverage", jumpText);
    }

    [Fact]
    public void SingleSiteFindingKeepsTheQuickFix()
    {
        var finding = new HealthFinding
        {
            Severity = "Warning",
            Category = "No HTTPS binding",
            Target = "Portal",
            Message = "Site 'Portal' has no HTTPS binding.",
            ActionLabel = "Show plain HTTP endpoints",
            ActionKind = FindingActionKind.OpenHttpCoverage,
            SiteName = "Portal"
        };

        var (fixVisible, jumpText) = ButtonsFor(finding);

        Assert.False(fixVisible);
        Assert.Equal("Open HTTP Coverage", jumpText);
    }

    [Fact]
    public void ChecklistFindingOpensTheChecklistInsteadOfAQuickFix()
    {
        var finding = new HealthFinding
        {
            Severity = "Warning",
            Category = "CIS IIS 10 baseline",
            Target = "IIS configuration (machine-wide)",
            Message = "2 CIS IIS 10 control(s) do not match the benchmark: 1.3 Directory browsing is disabled.",
            ActionLabel = "Open CIS checklist",
            ActionKind = FindingActionKind.OpenCisChecklist
        };

        var (fixVisible, jumpText) = ButtonsFor(finding);

        Assert.False(fixVisible);
        Assert.Equal("Open CIS checklist", jumpText);
    }

    [Fact]
    public void BindingFindingKeepsTheQuickFix()
    {
        var finding = new HealthFinding
        {
            Severity = "Critical",
            Category = "Missing certificate",
            Target = "Shop (*:443:shop.example.com)",
            Message = "The certificate is missing from the store.",
            ActionLabel = "Assign certificate…",
            ActionKind = FindingActionKind.AssignCertificate,
            SiteName = "Shop",
            BindingInformation = "*:443:shop.example.com"
        };

        var (fixVisible, jumpText) = ButtonsFor(finding);

        Assert.True(fixVisible);
        Assert.Equal("Jump to row", jumpText);
    }
}
