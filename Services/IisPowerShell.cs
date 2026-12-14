using System.Diagnostics;
using System.Text;
using System.Text.Json;

namespace MicronIISSSLManager.Services;

/// <summary>
/// Runs IISAdministration cmdlets in Windows PowerShell, which is the host that ships the module.
///
/// One <c>powershell.exe</c> process per call: the script arrives on standard input and reads its
/// values from the script's own text, so nothing (and in particular no password) ever appears on the
/// command line or in a temporary file. Values are base64-encoded UTF-16 inside that script so the
/// piped text stays ASCII and a store path with non-ASCII characters survives the console code page.
///
/// Results come back as base64 markers rather than console text, so the reply is not affected by the
/// child's output encoding. The probe and the admin operations share this one path.
/// </summary>
internal static class IisPowerShell
{
    /// <summary>Cmdlet answer as name/value pairs; empty when the command returns nothing.</summary>
    public sealed record Result(bool Ok, string Error, IReadOnlyDictionary<string, string> Values);

    private static readonly IReadOnlyDictionary<string, string> NoValues =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

    private const string DataMarker = "__DATA__";
    private const string ErrorMarker = "__ERROR__";

    /// <summary>
    /// The whole script is fixed except for parameter assignments, which are values only: the command
    /// name is one of the constants the callers pass, and parameter names are fixed literals.
    /// </summary>
    internal static string BuildScript(
        string command,
        IReadOnlyDictionary<string, string>? parameters,
        IReadOnlyDictionary<string, string>? secrets,
        IReadOnlyCollection<string>? switches = null)
    {
        // Windows PowerShell reads "-Command -" line by line, so a multi-line script would be split
        // into separate commands (and a lone "try {" would fail). The whole script is one line.
        var script = new StringBuilder();

        script.Append("$ProgressPreference = 'SilentlyContinue';");
        script.Append("$ErrorActionPreference = 'Stop';");
        script.Append("try {");
        script.Append("Import-Module IISAdministration -ErrorAction Stop;");
        script.Append("$p = @{};");

        foreach (var parameter in parameters ?? NoValues)
        {
            script.Append("$p['").Append(parameter.Key).Append("'] = ")
                  .Append(ValueExpression(parameter.Value)).Append(';');
        }

        foreach (var secret in secrets ?? NoValues)
        {
            script.Append("$p['").Append(secret.Key).Append("'] = ConvertTo-SecureString -String ")
                  .Append(ValueExpression(secret.Value)).Append(" -AsPlainText -Force;");
        }

        if (switches is not null)
        {
            foreach (var sw in switches)
                script.Append("$p['").Append(sw).Append("'] = $true;");
        }

        script.Append("$r = ").Append(command).Append(" @p;");
        script.Append("$o = [ordered]@{};");
        script.Append("if ($null -ne $r) { foreach ($x in $r.PSObject.Properties) {");
        script.Append("$v = $x.Value;");
        script.Append("if ($null -eq $v) { $o[$x.Name] = '' } ");
        script.Append("elseif ($v -is [System.Security.SecureString]) { $o[$x.Name] = 'configured' } ");
        script.Append("else { $o[$x.Name] = [string]$v } }; };");
        script.Append("$json = $o | ConvertTo-Json -Compress;");
        script.Append($"Write-Output ('{DataMarker}' + [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($json)));");
        script.Append("exit 0 } ");
        script.Append("catch { ");
        script.Append("$message = ($_ | Out-String).Trim();");
        script.Append("if (-not $message) { $message = 'the cmdlet reported an error with no details' };");
        script.Append($"Write-Output ('{ErrorMarker}' + [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($message)));");
        script.Append("exit 1 }");

        return script.ToString();
    }

    public static Result Invoke(
        string command,
        IReadOnlyDictionary<string, string>? parameters,
        IReadOnlyDictionary<string, string>? secrets,
        TimeSpan timeout,
        IReadOnlyCollection<string>? switches = null)
    {
        try
        {
            var startInfo = new ProcessStartInfo
            {
                FileName = "powershell.exe",
                Arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command -",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                StandardOutputEncoding = Encoding.UTF8
            };

            using var process = Process.Start(startInfo);
            if (process is null)
                return Failed("Windows PowerShell (powershell.exe) could not be started");

            process.StandardInput.Write(BuildScript(command, parameters, secrets, switches));
            process.StandardInput.Close();

            var stdout = process.StandardOutput.ReadToEndAsync();

            if (!process.WaitForExit((int)timeout.TotalMilliseconds))
            {
                try { process.Kill(entireProcessTree: true); }
                catch (Exception) { /* the process is being torn down either way */ }

                return Failed($"the cmdlet did not answer within {timeout.TotalSeconds:0} seconds");
            }

            var output = stdout.GetAwaiter().GetResult();

            if (process.ExitCode != 0)
            {
                var error = Extract(output, ErrorMarker);
                return Failed(error.Length > 0 ? error : $"powershell.exe exited with code {process.ExitCode}");
            }

            return new Result(true, "", Parse(Extract(output, DataMarker)));
        }
        catch (Exception ex)
        {
            return Failed(ex.Message);
        }
    }

    /// <summary>
    /// Values travel base64-encoded so the piped script is pure ASCII: Windows PowerShell reads the
    /// command text from stdin in the console code page. The password is in that pipe and nowhere else.
    /// </summary>
    private static string ValueExpression(string value) =>
        $"[Text.Encoding]::Unicode.GetString([Convert]::FromBase64String('{Convert.ToBase64String(Encoding.Unicode.GetBytes(value))}'))";

    private static string Extract(string output, string marker)
    {
        foreach (var line in output.Split('\n'))
        {
            var trimmed = line.Trim();
            if (trimmed.StartsWith(marker, StringComparison.Ordinal))
                return Decode(trimmed[marker.Length..]);
        }

        return "";
    }

    private static string Decode(string payload)
    {
        try
        {
            return Encoding.Unicode.GetString(Convert.FromBase64String(payload));
        }
        catch (FormatException)
        {
            return "";
        }
    }

    private static IReadOnlyDictionary<string, string> Parse(string json)
    {
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (json.Trim().Length == 0)
            return values;

        try
        {
            using var document = JsonDocument.Parse(json);
            if (document.RootElement.ValueKind != JsonValueKind.Object)
                return values;

            foreach (var property in document.RootElement.EnumerateObject())
            {
                values[property.Name] = property.Value.ValueKind switch
                {
                    JsonValueKind.Null => "",
                    JsonValueKind.String => property.Value.GetString() ?? "",
                    _ => property.Value.ToString()
                };
            }
        }
        catch (JsonException)
        {
            // A malformed answer is reported as no values; the caller decides what that means.
        }

        return values;
    }

    private static Result Failed(string message) => new(false, message, NoValues);
}
