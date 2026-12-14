using MicronIISSSLManager.Models;
using MicronIISSSLManager.Services;

namespace MicronIISSSLManager.UI;

/// <summary>
/// Read-only view of the change journal with a chain check and an export. Entries are never edited
/// from here; the journal is append-only.
/// </summary>
public sealed class JournalDialog : Form
{
    private readonly DataGridView _grid = new();
    private readonly Label _state = new();

    public JournalDialog()
    {
        var entries = ChangeJournalService.Read().ToList();

        Text = $"Change Journal ({entries.Count})";
        GridHelper.ApplyAppIcon(this);
        Width = 1120;
        Height = 640;
        MinimumSize = new Size(780, 420);
        StartPosition = FormStartPosition.CenterParent;

        _state.Text = entries.Count == 0
            ? $"No changes recorded yet. The journal is written to {ChangeJournalService.FilePath}."
            : $"{entries.Count} change(s) in {ChangeJournalService.FilePath}.";
        var banner = GridHelper.CreateBanner(_state, shaded: true);

        GridHelper.Configure(_grid);
        GridHelper.AttachRowTone<JournalEntry>(_grid, entry =>
            entry.Result.Equals("Failed", StringComparison.OrdinalIgnoreCase) ? RowTone.Bad : RowTone.Normal);
        // The file is append-only, so the last line is the newest. Reversing keeps same-second
        // entries in the right order, which a sort by time would not.
        GridHelper.Bind(_grid, Enumerable.Reverse(entries));

        var close = new Button { Text = "Close", DialogResult = DialogResult.Cancel };
        var export = new Button { Text = "Export…" };
        export.Click += (_, _) => ExportJournal();
        var verify = new Button { Text = "Verify chain" };
        verify.Click += (_, _) => VerifyChain();

        var bottom = GridHelper.CreateActionFlowBar(DockStyle.Bottom, FlowDirection.RightToLeft, close, export, verify);

        Controls.Add(_grid);
        Controls.Add(banner);
        Controls.Add(bottom);
        CancelButton = close;
    }

    private void VerifyChain()
    {
        var (ok, _, message) = ChangeJournalService.Verify();
        _state.Text = message;
        _state.ForeColor = ok ? Color.FromArgb(22, 101, 52) : Color.FromArgb(153, 27, 27);
    }

    private void ExportJournal()
    {
        using var dialog = new SaveFileDialog
        {
            Title = "Export change journal",
            Filter = "CSV Journal (*.csv)|*.csv|JSON Journal (*.json)|*.json",
            FileName = $"IIS-SSL-Change-Journal-{Environment.MachineName}-{DateTime.Now:yyyyMMdd-HHmm}"
        };

        if (dialog.ShowDialog(this) != DialogResult.OK) return;

        var (ok, count, error) = ChangeJournalService.Export(dialog.FileName);
        MessageBox.Show(
            this,
            ok ? $"Exported {count} journal entr{(count == 1 ? "y" : "ies")} to:\n{dialog.FileName}" : error,
            ok ? "Journal exported" : "Journal export failed",
            MessageBoxButtons.OK,
            ok ? MessageBoxIcon.Information : MessageBoxIcon.Error);
    }
}
