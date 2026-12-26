namespace MicronIISSSLManager.Models;

/// <summary>One download and fixed build that Microsoft lists for a security problem.</summary>
public sealed class IisPatchFixedBuild
{
    public string Version { get; init; } = "";
    public string Kb { get; init; } = "";
    public bool Hotpatch { get; init; }
}

/// <summary>One affected product that Microsoft lists for a security problem.</summary>
public sealed class IisPatchFeedProduct
{
    public string Product { get; init; } = "";
    public string Platform { get; init; } = "";
    public IReadOnlyList<IisPatchFixedBuild> Fixes { get; init; } = Array.Empty<IisPatchFixedBuild>();
}

/// <summary>One IIS, HTTP.sys or ASP.NET security problem from Microsoft's online list.</summary>
public sealed class IisPatchFeedItem
{
    public string Cve { get; init; } = "";
    public string Title { get; init; } = "";
    public string Description { get; init; } = "";
    public string Impact { get; init; } = "";
    public string Severity { get; init; } = "";
    public string CvssScore { get; init; } = "";
    public string CvssVector { get; init; } = "";
    public string Tag { get; init; } = "";
    public string Exploitation { get; init; } = "";
    public bool Exploited { get; init; }
    public bool IsDotNet { get; init; }
    public DateTimeOffset ReleaseDate { get; init; }
    public IReadOnlyList<IisPatchFeedProduct> Products { get; init; } = Array.Empty<IisPatchFeedProduct>();
}

/// <summary>A saved copy of the recent IIS security list from Microsoft.</summary>
public sealed class IisPatchFeed
{
    public DateTimeOffset FetchedAt { get; init; }
    public IReadOnlyList<IisPatchFeedItem> Items { get; init; } = Array.Empty<IisPatchFeedItem>();
}
