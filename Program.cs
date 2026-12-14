using System.Text.Json;
using MicronIISSSLManager.Services;

namespace MicronIISSSLManager;

internal static class Program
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
                    "MICRON IIS SSL Manager",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Warning);
                return 1;
            }
        }

        if (CliAuditRunner.ShouldHandle(args))
            return CliAuditRunner.Run(args);

        ApplicationConfiguration.Initialize();
        Application.Run(new MainForm());
        return 0;
    }
}

internal sealed record UiResumeState(string TabKey, string SiteName, string BindingInformation);
