using System.Reflection;
using System.Runtime.InteropServices;

namespace MicronIISSSLManager.Services;

public sealed record ScheduledAuditConfig(
    bool Enabled,
    bool Daily,
    int Hour,
    int Minute,
    bool IncludeTlsProbe,
    bool IncludeTlsAudit,
    bool FailOnWarning,
    string WebhookUrl,
    bool AutoRenewAcme = false,
    string ExportPdfDirectory = "",
    int ExportKeepDays = 30,
    bool AutoRenewHandoff = false,
    bool WebhookDigestOnly = false);

public sealed record ScheduledAuditStatus(
    bool Exists,
    bool Enabled,
    string NextRunDisplay,
    string LastRunDisplay,
    string ArgumentsDisplay,
    string Error,
    bool IsDaily = true,
    int Hour = 8,
    int Minute = 0);

internal interface IScheduledTaskBackend
{
    ScheduledAuditStatus Inspect(string taskName);
    (bool Ok, string Error) CreateOrUpdate(string taskName, string executablePath, string arguments, ScheduledAuditConfig config);
    (bool Ok, string Error) Delete(string taskName);
}

/// <summary>
/// Pure C# Windows Task Scheduler COM (<c>Schedule.Service</c>) manager for scheduling headless
/// <c>MicroIIS-Care.exe --audit</c> compliance checks without PowerShell or schtasks scripts.
/// </summary>
public sealed class ScheduledTaskService
{
    public const string DefaultTaskName = "MicroIIS-Care Daily SSL Audit";
    internal const string LegacyTaskName = "MICRO-ISS-Manager Daily SSL Audit";

    private readonly IScheduledTaskBackend _backend;

    public ScheduledTaskService() : this(new ComTaskSchedulerBackend())
    {
    }

    internal ScheduledTaskService(IScheduledTaskBackend backend)
    {
        _backend = backend;
    }

    public static string BuildAuditArguments(ScheduledAuditConfig config)
    {
        var args = new List<string> { "--audit" };
        if (config.IncludeTlsProbe) args.Add("--tls");
        if (config.IncludeTlsAudit) args.Add("--tls-audit");
        if (config.AutoRenewAcme) args.Add("--renew-acme");
        if (config.AutoRenewHandoff) args.Add("--renew-handoff");
        if (config.FailOnWarning) args.Add("--fail-on-warn");
        if (config.WebhookDigestOnly) args.Add("--webhook-digest");
        if (!string.IsNullOrWhiteSpace(config.WebhookUrl))
        {
            var trimmed = config.WebhookUrl.Trim().Replace("\"", "");
            args.Add("--webhook");
            args.Add($"\"{trimmed}\"");
        }
        if (!string.IsNullOrWhiteSpace(config.ExportPdfDirectory))
        {
            var trimmedDir = config.ExportPdfDirectory.Trim().Replace("\"", "");
            args.Add("--export-dir");
            args.Add($"\"{trimmedDir}\"");
            args.Add("--export-keep");
            args.Add(Math.Clamp(config.ExportKeepDays, 1, 3650).ToString(System.Globalization.CultureInfo.InvariantCulture));
        }
        return string.Join(" ", args);
    }

    public static (bool IncludeTlsProbe, bool IncludeTlsAudit, bool AutoRenewAcme, bool FailOnWarning, string WebhookUrl, string ExportPdfDirectory, int ExportKeepDays, bool AutoRenewHandoff, bool WebhookDigestOnly) ParseAuditArguments(string arguments)
    {
        if (string.IsNullOrWhiteSpace(arguments))
            return (true, false, false, true, "", "", 30, false, false);

        var tokens = new List<string>();
        var current = new System.Text.StringBuilder();
        var inQuotes = false;
        foreach (var ch in arguments)
        {
            if (ch == '"')
            {
                inQuotes = !inQuotes;
                continue;
            }
            if (!inQuotes && char.IsWhiteSpace(ch))
            {
                if (current.Length > 0)
                {
                    tokens.Add(current.ToString());
                    current.Clear();
                }
                continue;
            }
            current.Append(ch);
        }
        if (current.Length > 0)
            tokens.Add(current.ToString());

        var includeTls = tokens.Any(t => t.Equals("--tls", StringComparison.OrdinalIgnoreCase));
        var includeAudit = tokens.Any(t => t.Equals("--tls-audit", StringComparison.OrdinalIgnoreCase));
        var renewAcme = tokens.Any(t => t.Equals("--renew-acme", StringComparison.OrdinalIgnoreCase));
        var renewHandoff = tokens.Any(t => t.Equals("--renew-handoff", StringComparison.OrdinalIgnoreCase));
        var failOnWarn = tokens.Any(t => t.Equals("--fail-on-warn", StringComparison.OrdinalIgnoreCase));
        var webhookDigest = tokens.Any(t => t.Equals("--webhook-digest", StringComparison.OrdinalIgnoreCase));
        var webhook = "";
        var exportDir = "";
        var keepDays = 30;
        for (var i = 0; i < tokens.Count - 1; i++)
        {
            if (tokens[i].Equals("--webhook", StringComparison.OrdinalIgnoreCase))
                webhook = tokens[i + 1];
            else if (tokens[i].Equals("--export-dir", StringComparison.OrdinalIgnoreCase))
                exportDir = tokens[i + 1];
            else if (tokens[i].Equals("--export-keep", StringComparison.OrdinalIgnoreCase) && int.TryParse(tokens[i + 1], out var parsedKeep))
                keepDays = Math.Clamp(parsedKeep, 1, 3650);
        }

        return (includeTls, includeAudit, renewAcme, failOnWarn, webhook, exportDir, keepDays, renewHandoff, webhookDigest);
    }

    public ScheduledAuditStatus Inspect(string taskName = DefaultTaskName)
    {
        var current = _backend.Inspect(taskName);
        if (!current.Exists && string.Equals(taskName, DefaultTaskName, StringComparison.Ordinal))
        {
            var legacy = _backend.Inspect(LegacyTaskName);
            if (legacy.Exists)
                return legacy;
        }
        return current;
    }

    public (bool Ok, string Error) Save(ScheduledAuditConfig config, string? executablePath = null, string taskName = DefaultTaskName)
    {
        var exe = executablePath ?? Environment.ProcessPath ?? "";
        if (string.IsNullOrWhiteSpace(exe))
            return (false, "Could not locate MicroIIS-Care.exe on disk.");

        if (!string.IsNullOrWhiteSpace(config.WebhookUrl))
        {
            if (!Uri.TryCreate(config.WebhookUrl.Trim(), UriKind.Absolute, out var uri) ||
                (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
            {
                return (false, "Webhook URL must start with http:// or https://.");
            }
        }

        if (config.Hour is < 0 or > 23 || config.Minute is < 0 or > 59)
            return (false, "Time must be a valid 24-hour clock time (00:00–23:59).");

        var args = BuildAuditArguments(config);
        return _backend.CreateOrUpdate(taskName, exe, args, config);
    }

    public (bool Ok, string Error) Remove(string taskName = DefaultTaskName) =>
        _backend.Delete(taskName);
}

internal sealed class ComTaskSchedulerBackend : IScheduledTaskBackend
{
    public ScheduledAuditStatus Inspect(string taskName)
    {
        try
        {
            var service = ConnectService();
            var root = Invoke(service, "GetFolder", @"\");
            var task = Invoke(root, "GetTask", taskName);
            var enabled = Convert.ToBoolean(GetProp(task, "Enabled"));
            var nextRun = FormatComDate(GetProp(task, "NextRunTime"));
            var lastRun = FormatComDate(GetProp(task, "LastRunTime"));

            var def = GetProp(task, "Definition");
            var actions = GetProp(def, "Actions");
            var args = "";
            if (Convert.ToInt32(GetProp(actions, "Count")) > 0)
            {
                var action = GetProp(actions, "Item", 1);
                args = Convert.ToString(GetProp(action, "Arguments")) ?? "";
            }

            var isDaily = true;
            var hour = 8;
            var minute = 0;
            try
            {
                var triggers = GetProp(def, "Triggers");
                if (Convert.ToInt32(GetProp(triggers, "Count")) > 0)
                {
                    var trigger = GetProp(triggers, "Item", 1);
                    isDaily = Convert.ToInt32(GetProp(trigger, "Type")) != 3;
                    var boundary = Convert.ToString(GetProp(trigger, "StartBoundary")) ?? "";
                    if (DateTimeOffset.TryParse(boundary, out var parsedStart))
                    {
                        hour = parsedStart.Hour;
                        minute = parsedStart.Minute;
                    }
                }
            }
            catch
            {
                // Keep default schedule display if custom trigger properties are unavailable.
            }

            return new ScheduledAuditStatus(true, enabled, nextRun, lastRun, args, "", isDaily, hour, minute);
        }
        catch (Exception ex) when (ex is TargetInvocationException or COMException or InvalidOperationException or MissingMethodException or UnauthorizedAccessException)
        {
            var inner = ex.InnerException ?? ex;
            if (inner is COMException ce && unchecked((uint)ce.HResult) == 0x80070002)
                return new ScheduledAuditStatus(false, false, "Not scheduled", "Never", "", "");

            return new ScheduledAuditStatus(false, false, "Unknown", "Unknown", "", inner.Message);
        }
    }

    public (bool Ok, string Error) CreateOrUpdate(string taskName, string executablePath, string arguments, ScheduledAuditConfig config)
    {
        try
        {
            var service = ConnectService();
            var root = Invoke(service, "GetFolder", @"\");
            var definition = Invoke(service, "NewTask", 0);

            var regInfo = GetProp(definition, "RegistrationInfo");
            SetProp(regInfo, "Description", "Automated IIS SSL, certificate expiry, and security patch audit by MicroIIS-Care.");

            var principal = GetProp(definition, "Principal");
            SetProp(principal, "UserId", "SYSTEM");
            SetProp(principal, "LogonType", 5); // TASK_LOGON_SERVICE_ACCOUNT
            SetProp(principal, "RunLevel", 1);  // TASK_RUNLEVEL_HIGHEST

            var settings = GetProp(definition, "Settings");
            SetProp(settings, "Enabled", config.Enabled);
            SetProp(settings, "StartWhenAvailable", true);

            var triggers = GetProp(definition, "Triggers");
            var triggerType = config.Daily ? 2 : 3; // 2 = Daily, 3 = Weekly
            var trigger = Invoke(triggers, "Create", triggerType);
            var start = DateTime.Today.AddHours(config.Hour).AddMinutes(config.Minute);
            if (start < DateTime.Now)
                start = start.AddDays(1);
            SetProp(trigger, "StartBoundary", start.ToString("yyyy-MM-dd'T'HH:mm:ss"));
            SetProp(trigger, "Enabled", true);
            if (config.Daily)
                SetProp(trigger, "DaysInterval", (short)1);
            else
                SetProp(trigger, "WeeksInterval", (short)1);

            var actions = GetProp(definition, "Actions");
            var action = Invoke(actions, "Create", 0); // TASK_ACTION_EXEC
            SetProp(action, "Path", executablePath);
            SetProp(action, "Arguments", arguments);

            // 6 = TASK_CREATE_OR_UPDATE, 5 = TASK_LOGON_SERVICE_ACCOUNT
            Invoke(root, "RegisterTaskDefinition", taskName, definition, 6, null!, null!, 5, null!);
            return (true, "");
        }
        catch (Exception ex) when (ex is TargetInvocationException or COMException or InvalidOperationException or UnauthorizedAccessException)
        {
            return (false, (ex.InnerException ?? ex).Message);
        }
    }

    public (bool Ok, string Error) Delete(string taskName)
    {
        try
        {
            var service = ConnectService();
            var root = Invoke(service, "GetFolder", @"\");
            Invoke(root, "DeleteTask", taskName, 0);
            return (true, "");
        }
        catch (Exception ex) when (ex is TargetInvocationException or COMException or InvalidOperationException or UnauthorizedAccessException)
        {
            var inner = ex.InnerException ?? ex;
            if (inner is COMException ce && unchecked((uint)ce.HResult) == 0x80070002)
                return (true, "");

            return (false, inner.Message);
        }
    }

    private static object ConnectService()
    {
        var type = Type.GetTypeFromProgID("Schedule.Service")
                   ?? throw new InvalidOperationException("Windows Task Scheduler COM interface is unavailable.");
        var service = Activator.CreateInstance(type)
                      ?? throw new InvalidOperationException("Could not create Task Scheduler instance.");
        Invoke(service, "Connect");
        return service;
    }

    private static string FormatComDate(object? value)
    {
        if (value is DateTime dt && dt.Year > 1900)
            return dt.ToString("yyyy-MM-dd HH:mm");
        return "—";
    }

    private static object Invoke(object target, string method, params object?[] args) =>
        target.GetType().InvokeMember(method, BindingFlags.InvokeMethod, null, target, args)
        ?? throw new InvalidOperationException($"Task Scheduler call {method} returned null.");

    private static object GetProp(object target, string prop, params object?[] args) =>
        target.GetType().InvokeMember(prop, BindingFlags.GetProperty, null, target, args)
        ?? throw new InvalidOperationException($"Task Scheduler property {prop} returned null.");

    private static void SetProp(object target, string prop, object value) =>
        target.GetType().InvokeMember(prop, BindingFlags.SetProperty, null, target, [value]);
}
