using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

/// <summary>
/// Reports websites that have no HTTPS binding, or that still serve plain HTTP endpoints.
/// The rest of the tool reads HTTPS bindings only, so without this check those sites stay invisible.
/// The rows behind the findings are also listed on the HTTP Coverage tab, which is where a finding sends the user.
/// </summary>
public static class HttpsCoverageService
{
    private const int MaxListedEndpoints = 4;

    public static IReadOnlyList<PlainHttpEndpointRow> Describe(
        IReadOnlyList<BindingRecord> httpsBindings,
        IReadOnlyList<PlainHttpBinding> httpBindings)
    {
        var httpsSites = new HashSet<string>(
            httpsBindings.Select(b => b.SiteName).Where(n => n.Length > 0),
            StringComparer.OrdinalIgnoreCase);

        return httpBindings
            .Select(b => new PlainHttpEndpointRow
            {
                SiteName = b.SiteName,
                Endpoint = b.Endpoint,
                HostName = string.IsNullOrWhiteSpace(b.HostName) ? "(no host name)" : b.HostName,
                Port = b.Port,
                BindingInformation = b.BindingInformation,
                SiteHasHttps = httpsSites.Contains(b.SiteName),
                IsLoopback = b.IsLoopback
            })
            .OrderBy(r => r.SiteName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(r => r.Endpoint, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public static IReadOnlyList<HealthFinding> Analyze(
        IReadOnlyList<BindingRecord> httpsBindings,
        IReadOnlyList<PlainHttpBinding> httpBindings)
    {
        var rows = Describe(httpsBindings, httpBindings);
        var findings = new List<HealthFinding>();

        foreach (var site in rows
                     .GroupBy(r => r.SiteName, StringComparer.OrdinalIgnoreCase)
                     .OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase))
        {
            var endpoints = site
                .Select(r => r.Endpoint)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            if (endpoints.Count == 0)
                continue;

            var hasHttps = site.First().SiteHasHttps;
            var loopbackOnly = site.All(r => r.IsLoopback);

            var listed = string.Join(", ", endpoints.Take(MaxListedEndpoints));
            if (endpoints.Count > MaxListedEndpoints)
                listed += $" (+{endpoints.Count - MaxListedEndpoints} more)";

            var message = hasHttps
                ? $"Site '{site.Key}' serves plain HTTP on {listed} as well as HTTPS. Redirect these endpoints to HTTPS or remove them."
                : $"Site '{site.Key}' has no HTTPS binding and serves plain HTTP on {listed}. Add an HTTPS binding, then redirect HTTP to HTTPS.";

            findings.Add(new HealthFinding
            {
                // Loopback endpoints are usually local development sites, so they are reported but not ranked as risk.
                Severity = loopbackOnly ? "Info" : "Warning",
                Category = hasHttps ? "Plain HTTP endpoint" : "No HTTPS binding",
                Target = site.Key,
                Message = message,
                ActionLabel = "Show plain HTTP endpoints",
                ActionKind = FindingActionKind.OpenHttpCoverage,
                SiteName = site.Key
            });
        }

        return findings;
    }

    /// <summary>One-line description of the HTTP Coverage tab content, shown above its grid.</summary>
    public static string Summarize(IReadOnlyList<PlainHttpEndpointRow> rows)
    {
        if (rows.Count == 0)
            return "No plain HTTP endpoints found. Every IIS website keeps its traffic on HTTPS, or has no bindings.";

        var sites = rows.Select(r => r.SiteName).Distinct(StringComparer.OrdinalIgnoreCase).Count();
        var sitesWithoutHttps = rows
            .Where(r => !r.SiteHasHttps)
            .Select(r => r.SiteName)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Count();

        return $"{rows.Count} plain HTTP endpoint(s) on {sites} site(s); {sitesWithoutHttps} site(s) have no HTTPS binding. " +
               "Add an HTTPS binding or remove the HTTP endpoint in IIS Manager, then select Refresh IIS.";
    }
}
