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

    /// <summary>
    /// Most sites that get their own finding. IIS sites with both HTTP and HTTPS are common, so
    /// those are aggregated into one finding instead of one row per site.
    /// </summary>
    public const int MaxDetailedSites = 5;

    private const int MaxListedSites = 3;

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
                PhysicalPath = b.PhysicalPath,
                SiteHasHttps = httpsSites.Contains(b.SiteName),
                IsLoopback = b.IsLoopback
            })
            .OrderBy(r => r.SiteName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(r => r.Endpoint, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public static IReadOnlyList<HealthFinding> Analyze(
        IReadOnlyList<BindingRecord> httpsBindings,
        IReadOnlyList<PlainHttpBinding> httpBindings) =>
        Analyze(Describe(httpsBindings, httpBindings));

    /// <summary>
    /// Builds the findings from rows, so any live check already run on the HTTP Coverage tab is
    /// taken into account. A site whose plain HTTP endpoints all redirect to HTTPS is handled and
    /// drops out of the warnings.
    /// </summary>
    public static IReadOnlyList<HealthFinding> Analyze(IReadOnlyList<PlainHttpEndpointRow> rows)
    {
        var findings = new List<HealthFinding>();

        var sites = rows
            .GroupBy(r => r.SiteName, StringComparer.OrdinalIgnoreCase)
            .OrderBy(g => g.Key, StringComparer.OrdinalIgnoreCase)
            .Select(g => new SiteCoverage(
                g.Key,
                g.First().SiteHasHttps,
                g.All(r => r.IsLoopback),
                g.ToList()))
            .Where(s => s.Endpoints.Count > 0)
            .ToList();

        var withoutHttps = sites.Where(s => !s.HasHttps && !s.LoopbackOnly && !AllRedirect(s)).ToList();
        var loopbackOnly = sites.Where(s => s.LoopbackOnly && !AllRedirect(s)).ToList();
        var mixed = sites.Where(s => s.HasHttps && !s.LoopbackOnly && !AllRedirect(s)).ToList();

        // A site with no HTTPS at all is a real exposure, so it keeps its own finding, up to a cap.
        foreach (var site in withoutHttps.Take(MaxDetailedSites))
        {
            var listed = string.Join(", ", site.Endpoints.Select(r => r.Endpoint).Distinct(StringComparer.OrdinalIgnoreCase).Take(MaxListedEndpoints));
            if (site.Endpoints.Count > MaxListedEndpoints)
                listed += $" (+{site.Endpoints.Count - MaxListedEndpoints} more)";

            findings.Add(new HealthFinding
            {
                Severity = "Warning",
                Category = "No HTTPS binding",
                Target = site.Name,
                Message = $"Site '{site.Name}' has no HTTPS binding and serves plain HTTP on {listed}. Add an HTTPS binding, then redirect HTTP to HTTPS.",
                ActionLabel = "Show plain HTTP endpoints",
                ActionKind = FindingActionKind.OpenHttpCoverage,
                SiteName = site.Name
            });
        }

        if (withoutHttps.Count > MaxDetailedSites)
        {
            var rest = withoutHttps.Skip(MaxDetailedSites).ToList();
            findings.Add(Aggregate(
                "No HTTPS binding",
                "Warning",
                $"{rest.Count} more website(s) have no HTTPS binding: {ListSites(rest)}. The HTTP Coverage tab lists every endpoint.",
                "More websites without HTTPS"));
        }

        // A port 80 binding next to HTTPS is the normal case, so one finding covers them all.
        if (mixed.Count > 0)
        {
            findings.Add(Aggregate(
                "Plain HTTP alongside HTTPS",
                "Warning",
                DescribeMixed(mixed),
                "Multiple websites"));
        }

        if (loopbackOnly.Count > 0)
        {
            findings.Add(Aggregate(
                "Loopback HTTP endpoint",
                "Info",
                $"{loopbackOnly.Count} website(s) serve plain HTTP on a loopback address only: {ListSites(loopbackOnly)}. " +
                "No action is needed unless another computer must reach them.",
                "Loopback websites"));
        }

        return findings;
    }

    private sealed record SiteCoverage(
        string Name,
        bool HasHttps,
        bool LoopbackOnly,
        IReadOnlyList<PlainHttpEndpointRow> Endpoints);

    private static bool AllRedirect(SiteCoverage site) =>
        site.Endpoints.All(r => IsRedirect(r.LiveCheck));

    private static bool IsRedirect(string liveCheck) =>
        liveCheck.StartsWith("Redirects to HTTPS", StringComparison.Ordinal);

    private static bool ServesContent(string liveCheck) =>
        liveCheck.StartsWith("Serves plain HTTP", StringComparison.Ordinal);

    private static string DescribeMixed(IReadOnlyList<SiteCoverage> sites)
    {
        var endpoints = sites.SelectMany(s => s.Endpoints).ToList();
        var probed = endpoints.Where(r => r.LiveCheck.Length > 0).ToList();
        var text = $"{sites.Count} website(s) also serve plain HTTP next to HTTPS: {ListSites(sites)}.";

        if (probed.Count == 0)
            return text + " Run Check endpoints on the HTTP Coverage tab to see which of them redirect to HTTPS.";

        var redirects = probed.Count(r => IsRedirect(r.LiveCheck));
        var serving = probed.Count(r => ServesContent(r.LiveCheck));
        var silent = probed.Count - redirects - serving;
        var tail = $" {probed.Count} of {endpoints.Count} endpoint(s) were checked: {redirects} redirect to HTTPS, {serving} serve content";
        return text + tail + (silent > 0 ? $", {silent} did not answer." : ".");
    }

    private static HealthFinding Aggregate(string category, string severity, string message, string target) => new()
    {
        Severity = severity,
        Category = category,
        Target = target,
        Message = message,
        ActionLabel = "Open HTTP Coverage",
        ActionKind = FindingActionKind.OpenHttpCoverage
    };

    private static string ListSites(IReadOnlyList<SiteCoverage> sites)
    {
        var listed = string.Join(", ", sites.Take(MaxListedSites).Select(s => s.Name));
        return sites.Count > MaxListedSites ? $"{listed} (+{sites.Count - MaxListedSites} more)" : listed;
    }

    /// <summary>One-line description of the HTTP Coverage tab content, shown above its grid.</summary>
    public static string Summarize(IReadOnlyList<PlainHttpEndpointRow> rows)
    {
        if (rows.Count == 0)
            return "No plain HTTP endpoints found. Every website uses a secure address (HTTPS), or has no web address yet.";

        var sites = rows.Select(r => r.SiteName).Distinct(StringComparer.OrdinalIgnoreCase).Count();
        var sitesWithoutHttps = rows
            .Where(r => !r.SiteHasHttps)
            .Select(r => r.SiteName)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Count();

        return $"{rows.Count} plain HTTP endpoint(s) on {sites} site(s); {sitesWithoutHttps} site(s) have no HTTPS binding. " +
               "Add a secure address in IIS Manager or remove the unsafe address, then click 'Check again' at the top.";
    }
}
