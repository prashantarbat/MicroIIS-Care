using Microsoft.Web.Administration;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

/// <summary>
/// Reads and applies the automated CIS IIS 10 benchmark controls that live in applicationHost.config.
/// A change copies applicationHost.config to the backup folder, writes one commit, then reads every
/// selected control again. Controls that need a person, or that another MICRON workflow handles, are
/// listed for reference and are never written here.
/// </summary>
public sealed class CisIisBenchmarkService
{
    public const string Compliant = CisBenchmarkStatus.Compliant;
    public const string NotCompliant = CisBenchmarkStatus.NotCompliant;
    public const string ManualCheck = CisBenchmarkStatus.ManualCheck;
    public const string HandledElsewhere = CisBenchmarkStatus.HandledElsewhere;
    public const string Unreadable = CisBenchmarkStatus.Unreadable;

    private const string RequestFilteringPath = "system.webServer/security/requestFiltering";

    private sealed record Definition(string Id, string Level, string Control, string Target, string Guidance);

    /// <summary>The automated IIS controls, in CIS order.</summary>
    private static readonly IReadOnlyList<Definition> IisDefinitions =
    [
        new("1.3", "L1", "Directory browsing is disabled", "Disabled",
            "Stops IIS from listing folder contents. Most sites do not use it."),
        new("3.4", "L1", "Detailed HTTP errors are hidden from remote clients", "DetailedLocalOnly",
            "Remote clients get a short error page; the server keeps the detailed one."),
        new("3.11", "L2", "X-Powered-By header is removed", "Removed",
            "Removes the header that names the ASP.NET version."),
        new("3.12", "L2", "Server header is removed", "Removed",
            "Removes the header that names the web server."),
        new("4.2", "L2", "Maximum URL length is 4096 bytes", "4096",
            "Rejects very long URLs before an application sees them."),
        new("4.3", "L2", "Maximum query string is 2048 bytes", "2048",
            "Rejects very long query strings before an application sees them."),
        new("4.4", "L2", "Non-ASCII characters in URLs are rejected", "Rejected",
            "Also known as allowHighBitCharacters = false."),
        new("4.5", "L1", "Double-encoded requests are rejected", "Rejected",
            "Also known as allowDoubleEscaping = false."),
        new("4.6", "L1", "HTTP TRACE verb is denied", "Denied",
            "Adds a TRACE deny rule to request filtering."),
        new("4.7", "L1", "Unlisted file extensions are rejected", "Rejected",
            "Test this first: it blocks any extension that is not on the allowed list, including downloads."),
        new("4.9", "L1", "Unlisted ISAPI extensions are denied", "Denied",
            "Also known as notListedIsapisAllowed = false."),
        new("4.10", "L1", "Unlisted CGI extensions are denied", "Denied",
            "Also known as notListedCgisAllowed = false.")
    ];

    /// <summary>
    /// Builds the full checklist. IIS is read once. When IIS cannot be read, the IIS controls are
    /// shown as "Could not read" and the rest of the checklist still appears.
    /// </summary>
    public IReadOnlyList<CisBenchmarkItem> Inspect()
    {
        var items = new List<CisBenchmarkItem>();

        Dictionary<string, (string Current, string Status)>? values = null;
        var readError = "";
        try
        {
            values = ReadIis();
        }
        catch (Exception ex)
        {
            readError = ex.Message;
        }

        foreach (var definition in IisDefinitions)
        {
            if (values is null)
            {
                items.Add(new CisBenchmarkItem
                {
                    Id = definition.Id,
                    Level = definition.Level,
                    Control = definition.Control,
                    Current = "Unknown",
                    Target = definition.Target,
                    Status = Unreadable,
                    Guidance = $"{definition.Guidance} IIS could not be read: {readError}",
                    Kind = CisBenchmarkKind.IisConfiguration
                });
                continue;
            }

            var (current, status) = values[definition.Id];
            items.Add(new CisBenchmarkItem
            {
                Id = definition.Id,
                Level = definition.Level,
                Control = definition.Control,
                Current = current,
                Target = definition.Target,
                Status = status,
                Guidance = status == Unreadable
                    ? definition.Guidance + " IIS could not read this section or attribute on this server."
                    : definition.Guidance,
                Kind = CisBenchmarkKind.IisConfiguration
            });
        }

        items.Add(new CisBenchmarkItem
        {
            Id = "7.1",
            Level = "L2",
            Control = "HSTS header is set",
            Current = "Set per site in web.config",
            Target = "HSTS on",
            Status = HandledElsewhere,
            Guidance = "Use HTTP Coverage → Apply HSTS / HTTPS redirect…, then restart the site.",
            Kind = CisBenchmarkKind.HandledElsewhere
        });

        var tlsHardened = false;
        var tlsError = "";
        try
        {
            tlsHardened = TlsHardeningService.Audit(new WindowsRegistryStore()) is null;
        }
        catch (Exception ex)
        {
            tlsError = ex.Message;
        }

        items.Add(new CisBenchmarkItem
        {
            Id = "7.2–7.12",
            Level = "L1",
            Control = "TLS protocols, weak ciphers and suite order",
            Current = tlsError.Length > 0 ? "Unknown" : tlsHardened ? "Hardened" : "Weak protocols or ciphers allowed",
            Target = "TLS 1.2/1.3 only, weak items off",
            Status = tlsError.Length > 0 ? Unreadable : tlsHardened ? Compliant : NotCompliant,
            Guidance = "Use View → Harden TLS (SCHANNEL)… and choose the Modern profile. A restart is needed. " +
                       (tlsError.Length > 0 ? tlsError : ""),
            Kind = CisBenchmarkKind.HandledElsewhere
        });

        items.Add(ManualItem("1.2", "L1", "Host headers are on all sites",
            "Every site should have a host name, not a wildcard address. Edit each site binding in " +
            "IIS Manager or with Add binding…, and give it a host name."));
        items.Add(ManualItem("1.7", "L1", "WebDAV feature is disabled",
            "WebDAV should not be installed. Remove WebDAV Publishing in Windows Features if no site needs it."));
        items.Add(ManualItem("2.8", "L2", "Credentials are not stored in configuration files",
            "No clear-text password should be in configuration. Move secrets to an encrypted section or a managed identity."));
        items.Add(ManualItem("5.1", "L1", "Default IIS log folder is moved off the system partition",
            "Logs should be on another partition. Change the folder in IIS Manager, site defaults, Logging."));

        return items;
    }

    /// <summary>
    /// Applies the selected IIS controls: backup first, then one commit, then a read-back. The
    /// exception is caught and reported because a locked section must not hide the backup.
    /// </summary>
    public CisBenchmarkResult Apply(IReadOnlyList<CisBenchmarkItem> items, string backupFolder)
    {
        var selected = items.Where(item => item.Selected && item.CanApply).ToList();
        if (selected.Count == 0)
        {
            return new CisBenchmarkResult(
                false, "Select at least one IIS control to apply. The manual and handled-elsewhere rows cannot be applied here.",
                "", Array.Empty<string>(), "");
        }

        string backupPath;
        try
        {
            backupPath = BackupConfig(backupFolder);
        }
        catch (Exception ex)
        {
            return new CisBenchmarkResult(
                false, "The configuration backup could not be written, so nothing was changed: " + ex.Message,
                "", Array.Empty<string>(), "");
        }

        try
        {
            using var manager = new ServerManager();
            var config = manager.GetApplicationHostConfiguration();

            foreach (var item in selected)
            {
                try
                {
                    SetValue(config, item.Id);
                }
                catch (Exception ex)
                {
                    // Nothing is committed, so an unsupported attribute or a locked section leaves
                    // the server unchanged. Name the control so the operator can act on it.
                    return new CisBenchmarkResult(
                        false,
                        $"Control {item.Id} ({item.Control}) could not be set: {ex.Message} " +
                        $"No change was committed. The backup from before the attempt is {backupPath}.",
                        "", Array.Empty<string>(), backupPath);
                }
            }

            manager.CommitChanges();
        }
        catch (Exception ex)
        {
            // The commit may have partly reached the file, so read the controls again instead of
            // guessing. The backup is named for a manual review.
            return new CisBenchmarkResult(
                false,
                $"The commit failed: {ex.Message} The backup from before the attempt is {backupPath}. " +
                DescribeCurrentState(selected),
                "", Array.Empty<string>(), backupPath);
        }

        var after = Inspect();
        var pending = selected
            .Select(item => after.FirstOrDefault(row => row.Id == item.Id))
            .Where(row => row is not null && row.Status != Compliant)
            .Select(row => $"{row!.Id} {row.Control} ({row.Status})")
            .ToList();

        var detail = $"Applied {selected.Count} CIS control(s). The configuration backup is {backupPath}.";
        detail += pending.Count == 0
            ? " IIS was read again and every selected control now matches its target."
            : $" IIS was read again; these controls still do not match: {string.Join("; ", pending)}.";

        return new CisBenchmarkResult(true, "", detail, pending, backupPath);
    }

    /// <summary>
    /// Builds one finding for the IIS controls that do not match the benchmark. A control that
    /// could not be read is not reported here; it stays as its own row in the checklist.
    /// </summary>
    public static HealthFinding? Audit(IReadOnlyList<CisBenchmarkItem> items)
    {
        var failing = items
            .Where(item => item.Kind == CisBenchmarkKind.IisConfiguration && item.Status == NotCompliant)
            .ToList();

        if (failing.Count == 0)
            return null;

        var named = string.Join(", ", failing.Take(5).Select(item => $"{item.Id} {item.Control}"));
        if (failing.Count > 5)
            named += $" and {failing.Count - 5} more";

        return new HealthFinding
        {
            Severity = "Warning",
            Category = "CIS IIS 10 baseline",
            Target = "IIS configuration (machine-wide)",
            Message = $"{failing.Count} CIS IIS 10 control(s) do not match the benchmark: {named}. " +
                      "Open the checklist to review each current and target value, then apply what you choose. " +
                      "The change is machine-wide and is backed up first.",
            ActionLabel = "Open CIS checklist",
            ActionKind = FindingActionKind.OpenCisChecklist
        };
    }

    /// <summary>Reads the checklist and returns its finding, or null when every IIS control matches.</summary>
    public HealthFinding? Audit()
    {
        try
        {
            return Audit(Inspect());
        }
        catch (Exception)
        {
            // The finding must never break the rest of the health report.
            return null;
        }
    }

    /// <summary>
    /// Reads every controlled value from applicationHost.config. One missing section or attribute
    /// marks only its own row as unreadable, so an older IIS build still shows the other controls.
    /// </summary>
    private static Dictionary<string, (string Current, string Status)> ReadIis()
    {
        var values = new Dictionary<string, (string, string)>(StringComparer.Ordinal);

        using var manager = new ServerManager();
        var config = manager.GetApplicationHostConfiguration();

        Read(values, "1.3", () =>
        {
            var enabled = Convert.ToBoolean(config.GetSection("system.webServer/directoryBrowse")["enabled"] ?? false);
            return (enabled ? "Enabled" : "Disabled", enabled ? NotCompliant : Compliant);
        });

        Read(values, "3.4", () =>
        {
            var errorMode = config.GetSection("system.webServer/httpErrors")["errorMode"]?.ToString() ?? "DetailedLocalOnly";
            return (errorMode, string.Equals(errorMode, "DetailedLocalOnly", StringComparison.OrdinalIgnoreCase)
                ? Compliant : NotCompliant);
        });

        Read(values, "3.11", () =>
        {
            var headers = config.GetSection("system.webServer/httpProtocol").GetCollection("customHeaders");
            var poweredBy = headers.Any(header =>
                string.Equals(header["name"]?.ToString(), "X-Powered-By", StringComparison.OrdinalIgnoreCase));
            return (poweredBy ? "Present" : "Removed", poweredBy ? NotCompliant : Compliant);
        });

        Read(values, "3.12", () =>
        {
            var removed = Convert.ToBoolean(config.GetSection(RequestFilteringPath)["removeServerHeader"] ?? false);
            return (removed ? "Removed" : "Present", removed ? Compliant : NotCompliant);
        });

        Read(values, "4.2", () =>
        {
            var maxUrl = Convert.ToInt32(config.GetSection(RequestFilteringPath).GetChildElement("requestLimits")["maxUrl"] ?? 4096);
            return (maxUrl.ToString(System.Globalization.CultureInfo.InvariantCulture), maxUrl == 4096 ? Compliant : NotCompliant);
        });

        Read(values, "4.3", () =>
        {
            var maxQueryString = Convert.ToInt32(config.GetSection(RequestFilteringPath).GetChildElement("requestLimits")["maxQueryString"] ?? 2048);
            return (maxQueryString.ToString(System.Globalization.CultureInfo.InvariantCulture), maxQueryString == 2048 ? Compliant : NotCompliant);
        });

        Read(values, "4.4", () =>
        {
            var allowed = Convert.ToBoolean(config.GetSection(RequestFilteringPath)["allowHighBitCharacters"] ?? false);
            return (allowed ? "Allowed" : "Rejected", allowed ? NotCompliant : Compliant);
        });

        Read(values, "4.5", () =>
        {
            var allowed = Convert.ToBoolean(config.GetSection(RequestFilteringPath)["allowDoubleEscaping"] ?? false);
            return (allowed ? "Allowed" : "Rejected", allowed ? NotCompliant : Compliant);
        });

        Read(values, "4.6", () =>
        {
            var verbs = config.GetSection(RequestFilteringPath).GetCollection("verbs");
            var trace = verbs.FirstOrDefault(verb =>
                string.Equals(verb["verb"]?.ToString(), "TRACE", StringComparison.OrdinalIgnoreCase));
            var denied = trace is not null && !Convert.ToBoolean(trace["allowed"] ?? true);
            return (denied ? "Denied" : "Allowed", denied ? Compliant : NotCompliant);
        });

        Read(values, "4.7", () =>
        {
            var allowed = Convert.ToBoolean(config.GetSection(RequestFilteringPath).GetChildElement("fileExtensions")["allowUnlisted"] ?? true);
            return (allowed ? "Allowed" : "Rejected", allowed ? NotCompliant : Compliant);
        });

        Read(values, "4.9", () =>
        {
            var allowed = Convert.ToBoolean(config.GetSection(RequestFilteringPath).GetChildElement("isapiCgiRestriction")["notListedIsapisAllowed"] ?? false);
            return (allowed ? "Allowed" : "Denied", allowed ? NotCompliant : Compliant);
        });

        Read(values, "4.10", () =>
        {
            var allowed = Convert.ToBoolean(config.GetSection(RequestFilteringPath).GetChildElement("isapiCgiRestriction")["notListedCgisAllowed"] ?? false);
            return (allowed ? "Allowed" : "Denied", allowed ? NotCompliant : Compliant);
        });

        return values;
    }

    /// <summary>Names the state of the selected controls after a failed commit.</summary>
    private static string DescribeCurrentState(IReadOnlyList<CisBenchmarkItem> selected)
    {
        try
        {
            var after = new CisIisBenchmarkService().Inspect();
            var states = selected
                .Select(item => after.FirstOrDefault(row => row.Id == item.Id))
                .Where(row => row is not null)
                .Select(row => $"{row!.Id} {row.Status}")
                .ToList();

            return states.Count == 0
                ? "IIS could not be read again, so check the selected controls by hand."
                : "IIS now reports: " + string.Join(", ", states) + ".";
        }
        catch (Exception)
        {
            return "IIS could not be read again, so check the selected controls by hand.";
        }
    }

    private static void Read(
        Dictionary<string, (string Current, string Status)> values,
        string id,
        Func<(string Current, string Status)> read)
    {
        try
        {
            values[id] = read();
        }
        catch (Exception)
        {
            values[id] = ("Unknown", Unreadable);
        }
    }

    /// <summary>Writes one controlled value into the open configuration.</summary>
    private static void SetValue(Configuration config, string id)
    {
        switch (id)
        {
            case "1.3":
                config.GetSection("system.webServer/directoryBrowse")["enabled"] = false;
                break;
            case "3.4":
                config.GetSection("system.webServer/httpErrors")["errorMode"] = "DetailedLocalOnly";
                break;
            case "3.11":
                RemoveHeader(config, "X-Powered-By");
                break;
            case "3.12":
                config.GetSection(RequestFilteringPath)["removeServerHeader"] = true;
                break;
            case "4.2":
                config.GetSection(RequestFilteringPath).GetChildElement("requestLimits")["maxUrl"] = 4096;
                break;
            case "4.3":
                config.GetSection(RequestFilteringPath).GetChildElement("requestLimits")["maxQueryString"] = 2048;
                break;
            case "4.4":
                config.GetSection(RequestFilteringPath)["allowHighBitCharacters"] = false;
                break;
            case "4.5":
                config.GetSection(RequestFilteringPath)["allowDoubleEscaping"] = false;
                break;
            case "4.6":
                DenyVerb(config, "TRACE");
                break;
            case "4.7":
                config.GetSection(RequestFilteringPath).GetChildElement("fileExtensions")["allowUnlisted"] = false;
                break;
            case "4.9":
                config.GetSection(RequestFilteringPath).GetChildElement("isapiCgiRestriction")["notListedIsapisAllowed"] = false;
                break;
            case "4.10":
                config.GetSection(RequestFilteringPath).GetChildElement("isapiCgiRestriction")["notListedCgisAllowed"] = false;
                break;
        }
    }

    private static void RemoveHeader(Configuration config, string name)
    {
        var headers = config.GetSection("system.webServer/httpProtocol").GetCollection("customHeaders");

        foreach (var header in headers
                     .Where(h => string.Equals(h["name"]?.ToString(), name, StringComparison.OrdinalIgnoreCase))
                     .ToList())
        {
            headers.Remove(header);
        }
    }

    private static void DenyVerb(Configuration config, string verb)
    {
        var verbs = config.GetSection(RequestFilteringPath).GetCollection("verbs");

        var existing = verbs.FirstOrDefault(v =>
            string.Equals(v["verb"]?.ToString(), verb, StringComparison.OrdinalIgnoreCase));

        if (existing is not null)
        {
            existing["allowed"] = false;
            return;
        }

        var element = verbs.CreateElement("add");
        element["verb"] = verb;
        element["allowed"] = false;
        verbs.Add(element);
    }

    /// <summary>Copies applicationHost.config and reads the copy back before any write.</summary>
    private static string BackupConfig(string backupFolder)
    {
        var source = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            "System32", "inetsrv", "config", "applicationHost.config");

        Directory.CreateDirectory(backupFolder);
        var name = $"cis-{DateTime.Now:yyyyMMdd-HHmmss-fff}-{Guid.NewGuid().ToString("N")[..8]}-applicationHost.config";
        var path = Path.Combine(backupFolder, name);

        var bytes = File.ReadAllBytes(source);
        File.WriteAllBytes(path, bytes);
        if (!bytes.AsSpan().SequenceEqual(File.ReadAllBytes(path)))
        {
            File.Delete(path);
            throw new IOException($"The backup copy {path} did not match applicationHost.config when read back.");
        }

        return path;
    }

    private static CisBenchmarkItem ManualItem(string id, string level, string control, string guidance) =>
        new()
        {
            Id = id,
            Level = level,
            Control = control,
            Current = "Needs review",
            Target = "Reviewed",
            Status = ManualCheck,
            Guidance = guidance,
            Kind = CisBenchmarkKind.Manual
        };
}
