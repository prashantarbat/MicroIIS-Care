using System.Reflection;
using System.Windows.Forms;
using MicronIISSSLManager.Services;
using MicronIISSSLManager.UI;
using Xunit;

namespace MicronIISSSLManager.Tests;

[Collection("Journal")]
public sealed class JournalDialogTests
{
    private const BindingFlags F = BindingFlags.NonPublic | BindingFlags.Instance;

    [Fact]
    public void JournalDialogListsEntriesAndVerifiesTheChain()
    {
        var original = ChangeJournalService.FilePath;
        var folder = Path.Combine(Path.GetTempPath(), $"micron-journal-dialog-{Guid.NewGuid():N}");
        ChangeJournalService.FilePath = Path.Combine(folder, "changes.jsonl");
        Exception? failure = null;
        var rows = -1;
        var state = "";

        try
        {
            ChangeJournalService.Record("CCS enable", "D:\\CCS", "CCS enabled.", "State re-read: enabled.", true);
            ChangeJournalService.Record("Certificate assignment", "Shop", "Assigned ABCD.", "TLS verified.", true);

            var thread = new Thread(() =>
            {
                try
                {
                    Application.EnableVisualStyles();
                    using var dialog = new JournalDialog();
                    dialog.StartPosition = FormStartPosition.Manual;
                    dialog.Location = new Point(-4000, -4000);
                    dialog.ShowInTaskbar = false;
                    dialog.Show();
                    Application.DoEvents();

                    var grid = dialog.Controls.OfType<DataGridView>().First();
                    rows = grid.Rows.Count;

                    var verify = (Button)dialog.Controls.OfType<FlowLayoutPanel>()
                        .SelectMany(p => p.Controls.OfType<Button>())
                        .First(b => b.Text == "Verify chain");
                    verify.PerformClick();
                    Application.DoEvents();

                    state = ((Label)dialog.GetType().GetField("_state", F)!.GetValue(dialog)!).Text;
                    dialog.Close();
                }
                catch (Exception ex)
                {
                    failure = ex;
                }
            });

            thread.SetApartmentState(ApartmentState.STA);
            thread.Start();
            Assert.True(thread.Join(TimeSpan.FromSeconds(60)), "The journal dialog did not build in 60 seconds.");
            Assert.Null(failure);
            Assert.Equal(2, rows);
            Assert.Contains("No change detected", state, StringComparison.OrdinalIgnoreCase);
        }
        finally
        {
            ChangeJournalService.FilePath = original;
            if (Directory.Exists(folder)) Directory.Delete(folder, recursive: true);
        }
    }
}
