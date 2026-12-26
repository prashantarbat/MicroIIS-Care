using System.Globalization;
using System.Net;
using System.Text.Json;
using System.Text.RegularExpressions;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

/// <summary>Gets a fresh list of IIS security problems and fixed builds.</summary>
public interface IPatchFeedClient
{
    Task<IisPatchFeed> FetchAsync(CancellationToken ct);
}

/// <summary>
/// Reads the public Microsoft Security Update Guide API. It needs no key. It only reads; it changes nothing.
/// </summary>
public sealed partial class MsrcPatchFeedClient : IPatchFeedClient
{
    private const string ApiBase = "https://api.msrc.microsoft.com/sug/v2.0/en-US/";
    private static HttpClient Http = CreateHttpClient();

    public static void ReloadProxySettings() => Http = CreateHttpClient();

    private static HttpClient CreateHttpClient()
    {
        var client = new HttpClient(AppSettingsService.CreateHttpHandler()) { Timeout = TimeSpan.FromSeconds(6) };
        client.DefaultRequestHeaders.Accept.ParseAdd("application/json");
        client.DefaultRequestHeaders.UserAgent.ParseAdd($"MICRO-ISS-Manager/{AppInfo.Version}");
        return client;
    }

    [GeneratedRegex("<[^>]+>", RegexOptions.CultureInvariant)]
    private static partial Regex HtmlTagPattern();

    [GeneratedRegex(@"\s+", RegexOptions.CultureInvariant)]
    private static partial Regex WhitespacePattern();

    [GeneratedRegex(@"\s+AND\s+", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex AndPattern();

    public async Task<IisPatchFeed> FetchAsync(CancellationToken ct)
    {
        var since = DateTimeOffset.UtcNow.AddMonths(-12);
        var sinceText = since.UtcDateTime.ToString("yyyy-MM-dd'T'00:00:00'Z'", CultureInfo.InvariantCulture);
        var iisFilter = $"((contains(cveTitle,'Internet Information Services') or contains(cveTitle,'HTTP.sys') or contains(cveTitle,'Windows IIS')) and releaseDate ge {sinceText})";
        var netFilter = $"(contains(cveTitle,'.NET Framework') and releaseDate ge {sinceText})";

        var iisJson = await GetJsonAsync(
            "vulnerability?$filter=" + Uri.EscapeDataString(iisFilter) +
            "&$orderby=" + Uri.EscapeDataString("releaseDate desc") + "&$top=40", ct).ConfigureAwait(false);
        await Task.Delay(100, ct).ConfigureAwait(false);
        var netJson = await GetJsonAsync(
            "vulnerability?$filter=" + Uri.EscapeDataString(netFilter) +
            "&$orderby=" + Uri.EscapeDataString("releaseDate desc") + "&$top=40", ct).ConfigureAwait(false);

        var found = ParseVulnerabilities(iisJson, since).Take(12)
            .Concat(ParseVulnerabilities(netJson, since).Take(8))
            .GroupBy(item => item.Cve, StringComparer.OrdinalIgnoreCase)
            .Select(group => group.First())
            .OrderByDescending(item => item.ReleaseDate)
            .ToList();
        if (found.Count == 0)
            throw new InvalidOperationException("Microsoft's list had no IIS security items in the last 12 months.");

        var dotNetCves = found
            .Where(item => item.IsDotNet)
            .Select(item => item.Cve)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var productMap = new Dictionary<string, List<IisPatchFeedProduct>>(StringComparer.OrdinalIgnoreCase);
        foreach (var batch in found.Select(item => item.Cve).Chunk(10))
        {
            await Task.Delay(100, ct).ConfigureAwait(false);
            var filter = string.Join(" or ", batch.Select(cve => $"cveNumber eq '{cve}'"));
            var json = await GetJsonAsync(
                "affectedProduct?$filter=" + Uri.EscapeDataString(filter), ct).ConfigureAwait(false);
            foreach (var (cve, products) in ParseAffectedProducts(json, dotNetCves))
            {
                if (!productMap.TryGetValue(cve, out var list))
                {
                    list = new List<IisPatchFeedProduct>();
                    productMap[cve] = list;
                }
                list.AddRange(products);
            }
        }

        var items = found
            .Select(item => new IisPatchFeedItem
            {
                Cve = item.Cve,
                Title = item.Title,
                Description = item.Description,
                Impact = item.Impact,
                Severity = item.Severity,
                CvssScore = item.CvssScore,
                CvssVector = item.CvssVector,
                Tag = item.Tag,
                Exploitation = item.Exploitation,
                Exploited = item.Exploited,
                IsDotNet = item.IsDotNet,
                ReleaseDate = item.ReleaseDate,
                Products = productMap.TryGetValue(item.Cve, out var products)
                    ? products
                    : Array.Empty<IisPatchFeedProduct>()
            })
            .Where(item => item.Products.Count > 0)
            .ToList();
        if (items.Count == 0)
            throw new InvalidOperationException("Microsoft's list had no product details for recent IIS security items.");

        return new IisPatchFeed
        {
            FetchedAt = DateTimeOffset.Now,
            Items = items
        };
    }

    private static async Task<string> GetJsonAsync(string relativeUrl, CancellationToken ct)
    {
        using var response = await Http.GetAsync(new Uri(ApiBase + relativeUrl), ct).ConfigureAwait(false);
        response.EnsureSuccessStatusCode();
        var text = await response.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
        var trimmed = text.TrimStart();
        if (trimmed.Length == 0 || trimmed[0] != '{')
            throw new HttpRequestException("Microsoft's list did not return JSON.");
        return text;
    }

    /// <summary>Reads the vulnerability list JSON and keeps recent IIS, HTTP.sys and ASP.NET problems.</summary>
    public static IReadOnlyList<IisPatchFeedItem> ParseVulnerabilities(string json, DateTimeOffset since)
    {
        using var document = JsonDocument.Parse(json);
        if (!document.RootElement.TryGetProperty("value", out var array) || array.ValueKind != JsonValueKind.Array)
            return Array.Empty<IisPatchFeedItem>();

        var items = new List<IisPatchFeedItem>();
        foreach (var element in array.EnumerateArray())
        {
            if (element.ValueKind != JsonValueKind.Object) continue;
            var cve = Text(element, "cveNumber");
            var title = Text(element, "cveTitle");
            var tag = Text(element, "tag");
            if (string.IsNullOrWhiteSpace(cve) || string.IsNullOrWhiteSpace(title)) continue;
            if (!DateTimeOffset.TryParse(Text(element, "releaseDate"), CultureInfo.InvariantCulture,
                    DateTimeStyles.AssumeUniversal, out var released)) continue;
            if (released < since) continue;

            var isDotNet = title.Contains(".NET Framework", StringComparison.OrdinalIgnoreCase) ||
                tag.Equals(".NET Framework", StringComparison.OrdinalIgnoreCase);
            if (isDotNet)
            {
                var raw = element.GetRawText();
                if (!raw.Contains("ASP.NET", StringComparison.OrdinalIgnoreCase) &&
                    !raw.Contains("System.Web", StringComparison.OrdinalIgnoreCase))
                    continue;
            }
            else
            {
                var isIis = title.Contains("Internet Information Services", StringComparison.OrdinalIgnoreCase) ||
                    title.Contains("Windows IIS", StringComparison.OrdinalIgnoreCase) ||
                    title.Contains("IIS", StringComparison.OrdinalIgnoreCase) ||
                    title.Contains("HTTP.sys", StringComparison.OrdinalIgnoreCase);
                if (!isIis) continue;
            }

            var (cvssScore, cvssVector) = ExtractCvss(element);
            items.Add(new IisPatchFeedItem
            {
                Cve = cve,
                Title = title,
                Description = PlainText(Text(element, "description")),
                Impact = Text(element, "impact"),
                Severity = Text(element, "severity"),
                CvssScore = cvssScore,
                CvssVector = cvssVector,
                Tag = tag,
                Exploitation = Text(element, "latestSoftwareRelease"),
                Exploited = string.Equals(Text(element, "exploited"), "Yes", StringComparison.OrdinalIgnoreCase),
                IsDotNet = isDotNet,
                ReleaseDate = released
            });
        }
        return items;
    }

    /// <summary>Reads the affected product JSON and groups fixed builds and KBs by CVE.</summary>
    public static IReadOnlyDictionary<string, List<IisPatchFeedProduct>> ParseAffectedProducts(
        string json, ISet<string> dotNetCves)
    {
        var result = new Dictionary<string, List<IisPatchFeedProduct>>(StringComparer.OrdinalIgnoreCase);
        using var document = JsonDocument.Parse(json);
        if (!document.RootElement.TryGetProperty("value", out var array) || array.ValueKind != JsonValueKind.Array)
            return result;

        foreach (var element in array.EnumerateArray())
        {
            if (element.ValueKind != JsonValueKind.Object) continue;
            var cve = Text(element, "cveNumber");
            var productName = Text(element, "product");
            if (string.IsNullOrWhiteSpace(cve) || string.IsNullOrWhiteSpace(productName)) continue;

            var isDotNet = dotNetCves.Contains(cve) ||
                productName.StartsWith("Microsoft .NET Framework", StringComparison.OrdinalIgnoreCase);
            var fixes = new List<IisPatchFixedBuild>();
            if (element.TryGetProperty("kbArticles", out var articles) && articles.ValueKind == JsonValueKind.Array)
            {
                foreach (var article in articles.EnumerateArray())
                {
                    if (article.ValueKind != JsonValueKind.Object) continue;
                    var kb = NormalizeKb(Text(article, "articleName"));
                    var fixedText = Text(article, "fixedBuildNumber");
                    if (string.IsNullOrWhiteSpace(kb) || string.IsNullOrWhiteSpace(fixedText)) continue;
                    var hotpatch = Text(article, "downloadName")
                        .Contains("Hotpatch", StringComparison.OrdinalIgnoreCase);
                    foreach (var part in AndPattern().Split(fixedText))
                    {
                        var versionText = part.Trim();
                        if (!Version.TryParse(versionText, out _)) continue;
                        if (!isDotNet && !versionText.StartsWith("10.0.", StringComparison.Ordinal)) continue;
                        fixes.Add(new IisPatchFixedBuild { Version = versionText, Kb = kb, Hotpatch = hotpatch });
                    }
                }
            }
            if (fixes.Count == 0) continue;

            var product = new IisPatchFeedProduct
            {
                Product = productName,
                Platform = Text(element, "platform"),
                Fixes = fixes
            };
            if (!result.TryGetValue(cve, out var list))
            {
                list = new List<IisPatchFeedProduct>();
                result[cve] = list;
            }
            list.Add(product);
        }
        return result;
    }

    private static (string Score, string Vector) ExtractCvss(JsonElement element)
    {
        var score = ScoreText(element, "baseScore")
                    ?? ScoreText(element, "cvssScore")
                    ?? "";
        var vector = Text(element, "vectorString");

        if (element.TryGetProperty("cvssSets", out var sets) && sets.ValueKind == JsonValueKind.Array)
        {
            double bestNumeric = -1;
            foreach (var set in sets.EnumerateArray())
            {
                if (set.ValueKind != JsonValueKind.Object) continue;
                var setScore = ScoreText(set, "baseScore") ?? ScoreText(set, "cvssScore");
                var setVector = Text(set, "vectorString");
                if (setScore is not null &&
                    double.TryParse(setScore, NumberStyles.Float, CultureInfo.InvariantCulture, out var parsed) &&
                    parsed > bestNumeric)
                {
                    bestNumeric = parsed;
                    score = parsed.ToString("0.0", CultureInfo.InvariantCulture);
                    if (!string.IsNullOrEmpty(setVector))
                        vector = setVector;
                }
                else if (string.IsNullOrEmpty(vector) && !string.IsNullOrEmpty(setVector))
                {
                    vector = setVector;
                }
            }
        }

        if (score.Length > 0 && double.TryParse(score, NumberStyles.Float, CultureInfo.InvariantCulture, out var normalized))
            score = normalized.ToString("0.0", CultureInfo.InvariantCulture);

        return (score, vector);
    }

    private static string? ScoreText(JsonElement element, string propertyName)
    {
        if (!element.TryGetProperty(propertyName, out var value))
            return null;
        return value.ValueKind switch
        {
            JsonValueKind.Number when value.TryGetDouble(out var number) =>
                number.ToString("0.0", CultureInfo.InvariantCulture),
            JsonValueKind.String => string.IsNullOrWhiteSpace(value.GetString()) ? null : value.GetString()!.Trim(),
            _ => null
        };
    }

    private static string Text(JsonElement element, string propertyName)
    {
        if (!element.TryGetProperty(propertyName, out var value) || value.ValueKind != JsonValueKind.String)
            return "";
        return (value.GetString() ?? "").Trim();
    }

    private static string NormalizeKb(string articleName)
    {
        var kb = articleName.Trim();
        if (kb.Length == 0) return "";
        if (!kb.StartsWith("KB", StringComparison.OrdinalIgnoreCase))
            kb = "KB" + kb;
        return kb.ToUpperInvariant();
    }

    private static string PlainText(string html)
    {
        if (string.IsNullOrWhiteSpace(html)) return "";
        var withoutTags = HtmlTagPattern().Replace(html, " ");
        var decoded = WebUtility.HtmlDecode(withoutTags);
        return WhitespacePattern().Replace(decoded, " ").Trim();
    }
}
