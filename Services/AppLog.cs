using System.Text;

namespace MicronIISSSLManager.Services;

/// <summary>
/// Small append-only log for crashes and startup failures, written next to the settings so support
/// can read what happened without a debugger. It is not a general trace log.
/// </summary>
public static class AppLog
{
    /// <summary>Log folder. Tests point this at a temporary folder.</summary>
    public static string Folder { get; set; } = Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "MICRON", "IIS-SSL-Manager", "logs");

    public static string CurrentFile => Path.Combine(Folder, $"app-{DateTime.Now:yyyyMMdd}.log");

    /// <summary>Writes one entry and returns the log path, or an empty string when writing failed.</summary>
    public static string Write(string context, Exception? error = null)
    {
        try
        {
            Directory.CreateDirectory(Folder);
            var text = new StringBuilder()
                .Append(DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"))
                .Append(" [pid ").Append(Environment.ProcessId).Append("] ")
                .Append(context);
            if (error is not null)
                text.AppendLine().Append(error);
            text.AppendLine();
            File.AppendAllText(CurrentFile, text.ToString());
            return CurrentFile;
        }
        catch
        {
            // Never let logging hide the original failure.
            return "";
        }
    }

    /// <summary>Deletes daily logs older than the keep window. Called once at startup.</summary>
    public static void Prune(int keepDays = 14)
    {
        try
        {
            if (!Directory.Exists(Folder))
                return;

            var cutoff = DateTime.Now.Date.AddDays(-Math.Max(1, keepDays));
            foreach (var file in Directory.EnumerateFiles(Folder, "app-*.log"))
            {
                if (File.GetLastWriteTime(file) < cutoff)
                    File.Delete(file);
            }
        }
        catch
        {
            // Retention is best effort.
        }
    }
}
