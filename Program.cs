using System.Text.Json;
using MicronIISSSLManager.Services;

namespace MicronIISSSLManager;

internal static partial class Program
{
    [STAThread]
    private static int Main(string[] args)
    {
        if (args.Length > 0 && args[0] == "--ui-resume")
        {
            try
            {
                if (args.Length != 2)
                    throw new ArgumentException("The saved window context is missing.");

                var resumeState = JsonSerializer.Deserialize<UiResumeState>(Convert.FromBase64String(args[1]))
                    ?? throw new InvalidDataException("The saved window context could not be read.");

                ApplicationConfiguration.Initialize();
                Application.Run(new MainForm(resumeState));
                return 0;
            }
            catch (Exception ex) when (ex is ArgumentException or FormatException or JsonException or InvalidDataException)
            {
                ApplicationConfiguration.Initialize();
                MessageBox.Show(
                    $"The saved window context could not be restored: {ex.Message}",
                    "MICRO-ISS-Manager",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Warning);
                return 1;
            }
        }

        if (CliAuditRunner.ShouldHandle(args))
        {
            try
            {
                return CliAuditRunner.Run(args);
            }
            catch (Exception ex)
            {
                var log = AppLog.Write("CLI audit failed", ex);
                Console.Error.WriteLine($"ERROR: {ex.Message}");
                if (log.Length > 0)
                    Console.Error.WriteLine($"Log: {log}");
                return 3;
            }
        }

        using var singleMutex = new Mutex(initiallyOwned: true, @"Local\MICRO_ISS_Manager_SingleInstance", out var createdNew);
        if (!createdNew)
        {
            if (EventWaitHandle.TryOpenExisting(@"Local\MICRO_ISS_Manager_Wakeup", out var wake))
            {
                using (wake)
                    wake.Set();
            }
            return 0;
        }

        using var wakeupEvent = new EventWaitHandle(false, EventResetMode.AutoReset, @"Local\MICRO_ISS_Manager_Wakeup");

        ApplicationConfiguration.Initialize();
        InstallCrashHandlers();
        AppLog.Prune();
        Application.Run(new MainForm(null, wakeupEvent));
        return 0;
    }
}

internal sealed record UiResumeState(string TabKey, string SiteName, string BindingInformation, bool? EasyMode = null);

internal static partial class Program
{
    /// <summary>
    /// Keeps one bad click from closing the window silently: write the error and its stack to the
    /// daily log, then tell the user where the file is.
    /// </summary>
    private static void InstallCrashHandlers()
    {
        Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
        Application.ThreadException += (_, e) => ReportCrash("UI thread error", e.Exception);
        AppDomain.CurrentDomain.UnhandledException += (_, e) =>
            ReportCrash("Unhandled error", e.ExceptionObject as Exception);
    }

    private static void ReportCrash(string context, Exception? error)
    {
        var log = AppLog.Write(context, error);
        var detail = error?.Message ?? "Unknown error.";
        var where = log.Length > 0 ? $"\n\nLog file: {log}" : "";
        MessageBox.Show(
            $"MICRO-ISS-Manager hit an error and will stay open.\n\n{detail}{where}",
            "Unexpected error",
            MessageBoxButtons.OK,
            MessageBoxIcon.Error);
    }
}
