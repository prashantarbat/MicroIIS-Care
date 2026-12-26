using System.Diagnostics;
using System.Globalization;
using System.Text.Json;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

/// <summary>
/// The values the IIS patch check reads from the computer. Tests build this directly so they
/// never depend on the machine that runs them.
/// </summary>
public sealed class IisPatchEnvironment
{
    public string ProductName { get; init; } = "";
    public string DisplayVersion { get; init; } = "";
    public string InstallationType { get; init; } = "";
    public int Build { get; init; }
    public int Ubr { get; init; }
    public bool IisInstalled { get; init; }
    public bool RestartPending { get; init; }
    public IReadOnlyList<Version> SystemWebVersions { get; init; } = Array.Empty<Version>();
    public IReadOnlyList<string> InstalledKbNumbers { get; init; } = Array.Empty<string>();

    public string WindowsText => string.IsNullOrWhiteSpace(ProductName)
        ? $"Windows build {Build}.{Ubr}"
        : $"{ProductName} {DisplayVersion} (build {Build}.{Ubr})".Replace("  ", " ", StringComparison.Ordinal);
}

/// <summary>
/// Checks the computer for IIS, HTTP.sys and ASP.NET security problems. It uses the list from
/// Microsoft's Security Update Guide when it can, a saved copy when offline, and a built-in
/// December 2026 list as the last fallback. It only reads; it changes nothing.
/// </summary>
public sealed partial class IisPatchService
{
    private const string BuiltInSourceText = "Update list: built-in list from December 2026.";
    private const string BuiltInFailedSourceText =
        "Update list: Microsoft could not be reached today. Using the built-in list from December 2026.";

    private static readonly JsonSerializerOptions FeedJsonOptions = new() { WriteIndented = false };

    private readonly IPatchFeedClient _feedClient;
    private readonly string _cachePath;
    private readonly SemaphoreSlim _refreshLock = new(1, 1);
    private IisPatchFeed? _feed;
    private bool _feedFromSavedCopy;
    private bool _refreshFailed;

    public IisPatchService() : this(new MsrcPatchFeedClient(), DefaultCachePath())
    {
    }

    public IisPatchService(IPatchFeedClient feedClient, string? cacheFilePath = null)
    {
        _feedClient = feedClient;
        _cachePath = cacheFilePath ?? DefaultCachePath();
    }

    private sealed record FixedBuilds(
        int? Net2Fixed,
        int? Dec8Fixed,
        int? Dec10Fixed,
        string KbDec10,
        string KbDec8,
        string NetKb);

    private const string CveIis = "CVE-2026-105519";
    private const string CveHttpSys = "CVE-2026-145705";
    private const string CveAspNet = "CVE-2026-142748";

    [GeneratedRegex(@"KB\d{6,8}", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex KbPattern();

    public bool IsFeedStale => _feed is null || _feed.FetchedAt < DateTimeOffset.UtcNow.AddDays(-35);

    public string ExportFeed(string destinationPath)
    {
        var feed = _feed ?? LoadSavedFeed()
            ?? throw new InvalidOperationException("No downloaded Microsoft update feed is cached yet. Refresh online on an internet-connected PC first.");
        var full = Path.GetFullPath(destinationPath);
        var dir = Path.GetDirectoryName(full);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        File.WriteAllText(full, JsonSerializer.Serialize(feed, FeedJsonOptions));
        return full;
    }

    public int ImportFeed(string sourcePath)
    {
        var full = Path.GetFullPath(sourcePath);
        var json = File.ReadAllText(full);
        var feed = JsonSerializer.Deserialize<IisPatchFeed>(json, FeedJsonOptions);
        if (feed is null || feed.Items.Count == 0)
            throw new InvalidDataException("The selected JSON file does not contain a valid Microsoft IIS patch feed.");

        _feed = feed;
        _feedFromSavedCopy = true;
        _refreshFailed = false;
        SaveFeed(feed);
        return feed.Items.Count;
    }

    public IisPatchCheckResult Check() => Check(ReadEnvironment());

    public IisPatchCheckResult Check(IisPatchEnvironment env)
    {
        if (_feed is not null)
            return CheckWithFeed(env, _feed, _feedFromSavedCopy);
        return CheckBuiltIn(env);
    }

    /// <summary>
    /// Gets a fresh IIS security list from Microsoft and saves a copy on this computer. It never throws.
    /// Returns true when the live list was read.
    /// </summary>
    public async Task<bool> RefreshOnlineAsync(CancellationToken ct = default)
    {
        await _refreshLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(12));
            try
            {
                var feed = await _feedClient.FetchAsync(timeout.Token).ConfigureAwait(false);
                _feed = feed;
                _feedFromSavedCopy = false;
                _refreshFailed = false;
                SaveFeed(feed);
                return true;
            }
            catch (Exception ex) when (IsRefreshFailure(ex))
            {
                _refreshFailed = true;
                var saved = LoadSavedFeed();
                _feed = saved;
                _feedFromSavedCopy = saved is not null;
                return false;
            }
        }
        finally
        {
            _refreshLock.Release();
        }
    }

    private static string DefaultCachePath() => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "MICRON_IIS_SSL_Manager", "iis-patch-feed.json");

    private static bool IsStorageFailure(Exception ex) =>
        ex is IOException or UnauthorizedAccessException or JsonException or NotSupportedException;

    private static bool IsRefreshFailure(Exception ex) =>
        ex is HttpRequestException or OperationCanceledException or InvalidOperationException ||
        IsStorageFailure(ex);

    private void SaveFeed(IisPatchFeed feed)
    {
        try
        {
            var folder = Path.GetDirectoryName(_cachePath);
            if (!string.IsNullOrEmpty(folder)) Directory.CreateDirectory(folder);
            File.WriteAllText(_cachePath, JsonSerializer.Serialize(feed, FeedJsonOptions));
        }
        catch (Exception ex) when (IsStorageFailure(ex))
        {
            // A saved copy helps when offline. The check still works without it.
        }
    }

    private IisPatchFeed? LoadSavedFeed()
    {
        try
        {
            if (!File.Exists(_cachePath)) return null;
            var feed = JsonSerializer.Deserialize<IisPatchFeed>(File.ReadAllText(_cachePath), FeedJsonOptions);
            return feed is { Items.Count: > 0 } ? feed : null;
        }
        catch (Exception ex) when (IsStorageFailure(ex))
        {
            return null;
        }
    }

    private IisPatchCheckResult CheckBuiltIn(IisPatchEnvironment env)
    {
        var fix = FixedFor(env);
        var hotpatchIis = HasKb(env, "KB5143587", "KB5143588");
        var hotpatchHttp = HasKb(env, "KB5143587", "KB5143588", "KB5134633", "KB5135659");

        var items = new[]
        {
            CheckIis(env, fix, hotpatchIis),
            CheckHttpSys(env, fix, hotpatchHttp),
            CheckAspNet(env, fix)
        };

        return BuildResult(env, items, _refreshFailed ? BuiltInFailedSourceText : BuiltInSourceText);
    }

    private static IisPatchCheckResult CheckWithFeed(IisPatchEnvironment env, IisPatchFeed feed, bool savedCopy)
    {
        var feedKnowsBuild = feed.Items.Any(item =>
            !item.IsDotNet && item.Products.Any(product =>
                product.Fixes.Any(fix => TryParseOsFix(fix.Version, out var build, out _) && build == env.Build)));

        var rows = new List<IisPatchVulnerability>();
        foreach (var item in feed.Items)
        {
            var row = EvaluateFeedItem(env, item, feedKnowsBuild);
            if (row is not null) rows.Add(row);
        }

        return BuildResult(env, rows, FeedSourceText(feed, savedCopy));
    }

    private static IisPatchCheckResult BuildResult(
        IisPatchEnvironment env, IReadOnlyList<IisPatchVulnerability> items, string sourceText)
    {
        var missing = items.Count(item => item.State == IisPatchState.MissingPatch);
        var noFix = items.Count(item => item.State == IisPatchState.NoFixListed);
        var patched = items.Any(item => item.State == IisPatchState.Patched);

        var headline = !env.IisInstalled
            ? "IIS is not installed on this computer. The IIS problems below do not apply here."
            : items.Count == 0
                ? "Microsoft lists no current IIS security problems for this computer."
                : missing > 0
                    ? $"Action needed: {missing} IIS security problem(s) are not fixed on this server."
                    : noFix > 0
                        ? "This Windows version has no fix for some IIS security problems. Keep it off the internet and plan to upgrade."
                        : env.RestartPending && patched
                            ? "The updates are installed. Restart the whole computer to finish."
                            : "All known IIS security fixes for this server are installed.";

        var advice = !env.IisInstalled
            ? "Nothing to do for IIS. Windows Update still keeps the rest of the computer safe."
            : missing > 0
                ? "Install the missing update in Windows Update, then restart the whole computer. Restarting IIS alone is not enough."
                : noFix > 0
                    ? "Microsoft lists no fix for this Windows version. Take the server off the internet and upgrade or replace it."
                    : env.RestartPending && patched
                        ? "Restart the whole computer. Restarting IIS alone is not enough."
                        : "Nothing to do. Run this check again after each Windows update day.";

        return new IisPatchCheckResult
        {
            WindowsText = env.WindowsText,
            IisInstalled = env.IisInstalled,
            RestartPending = env.RestartPending,
            Items = items,
            Headline = headline,
            Advice = advice,
            MissingCount = missing,
            NoFixCount = noFix,
            SourceText = sourceText
        };
    }

    private static string FeedSourceText(IisPatchFeed feed, bool savedCopy)
    {
        var date = feed.FetchedAt.ToString("d MMMM yyyy 'at' HH:mm", CultureInfo.InvariantCulture);
        var stale = feed.FetchedAt < DateTimeOffset.UtcNow.AddDays(-35)
            ? " (older than 35 days — refresh online or import a newer offline feed when possible)"
            : "";
        return savedCopy
            ? $"Update list: Microsoft could not be reached today. Using the saved copy from {date}.{stale}"
            : $"Update list: from Microsoft's Security Update Guide, checked {date}.{stale}";
    }

    private sealed record FeedOutcome(IisPatchState State, string Status, string FixText, string Detail);

    private static IisPatchVulnerability? EvaluateFeedItem(IisPatchEnvironment env, IisPatchFeedItem item, bool feedKnowsBuild)
    {
        var outcome = EvaluateFeedOutcome(env, item, feedKnowsBuild);
        if (outcome is null) return null;
        return Row(item.Cve, PlainFeedTitle(item), PlainFeedWhat(item), PlainExploited(item),
            string.IsNullOrWhiteSpace(item.Severity) ? "Important" : item.Severity,
            outcome.State, outcome.Status, outcome.FixText, outcome.Detail,
            item.CvssScore, item.CvssVector);
    }

    private static FeedOutcome? EvaluateFeedOutcome(IisPatchEnvironment env, IisPatchFeedItem item, bool feedKnowsBuild)
    {
        if (!env.IisInstalled)
            return new(IisPatchState.NotInstalled, "Not installed", "No action needed.", "IIS is not installed on this computer.");
        if (item.IsDotNet)
        {
            if (env.SystemWebVersions.Count == 0)
                return new(IisPatchState.NotInstalled, "Not installed", "No action needed.", "ASP.NET is not installed on this computer.");
            return EvaluateDotNetFeed(env, item);
        }
        return EvaluateWindowsFeed(env, item, feedKnowsBuild);
    }

    private static string PlainFeedTitle(IisPatchFeedItem item) =>
        $"{FeedComponent(item)} {FeedImpact(item)} ({item.Cve})";

    private static string FeedComponent(IisPatchFeedItem item) =>
        item.IsDotNet
            ? "ASP.NET"
            : item.Tag.Contains("HTTP.sys", StringComparison.OrdinalIgnoreCase) ||
              item.Title.Contains("HTTP.sys", StringComparison.OrdinalIgnoreCase)
                ? "HTTP.sys"
                : "IIS";

    private static string FeedImpact(IisPatchFeedItem item) => item.Impact switch
    {
        "Remote Code Execution" => "code run",
        "Elevation of Privilege" => "rights rise",
        "Information Disclosure" => "data leak",
        "Denial of Service" => "service stop",
        "Tampering" => "tampering",
        "Spoofing" => "spoofing",
        "Security Feature Bypass" => "security bypass",
        "" => "security problem",
        _ => item.Impact
    };

    private static string PlainFeedWhat(IisPatchFeedItem item) =>
        string.IsNullOrWhiteSpace(item.Description)
            ? "A security problem in this part of Windows. See the Microsoft page for details."
            : item.Description;

    private static string PlainExploited(IisPatchFeedItem item) =>
        item.Exploited
            ? "Yes. Attacks seen in the wild."
            : item.Exploitation.Contains("More Likely", StringComparison.OrdinalIgnoreCase)
                ? "Not yet. Microsoft says attacks are more likely."
                : "No. No attacks seen yet.";

    private static bool TryParseOsFix(string text, out int build, out int ubr)
    {
        build = 0;
        ubr = 0;
        if (!Version.TryParse(text, out var version)) return false;
        if (version.Major != 10 || version.Minor != 0 || version.Build <= 0 || version.Revision < 0) return false;
        build = version.Build;
        ubr = version.Revision;
        return true;
    }

    private static FeedOutcome? EvaluateWindowsFeed(IisPatchEnvironment env, IisPatchFeedItem item, bool feedKnowsBuild)
    {
        if (!feedKnowsBuild)
            return new(IisPatchState.NoFixListed, "No fix listed",
                "Keep the server off the internet and plan to upgrade or replace it.",
                $"Microsoft lists no fix for Windows build {env.Build}.");

        var products = item.Products
            .Where(product => product.Fixes.Any(fix => TryParseOsFix(fix.Version, out var build, out _) && build == env.Build))
            .ToList();
        if (products.Count == 0) return null;

        var wantServer = env.InstallationType.StartsWith("Server", StringComparison.OrdinalIgnoreCase);
        var typed = products
            .Where(product => product.Product.Contains("Server", StringComparison.OrdinalIgnoreCase) == wantServer)
            .ToList();
        if (typed.Count == 0) return null;

        if (!wantServer && !string.IsNullOrWhiteSpace(env.DisplayVersion))
        {
            var versionMatch = typed
                .Where(product => product.Product.Contains(env.DisplayVersion, StringComparison.OrdinalIgnoreCase) ||
                                  product.Platform.Contains(env.DisplayVersion, StringComparison.OrdinalIgnoreCase))
                .ToList();
            if (versionMatch.Count > 0) typed = versionMatch;
        }

        var fixes = new List<(IisPatchFixedBuild Fix, int Ubr)>();
        foreach (var product in typed)
        {
            foreach (var fix in product.Fixes)
            {
                if (TryParseOsFix(fix.Version, out var build, out var ubr) && build == env.Build)
                    fixes.Add((fix, ubr));
            }
        }
        if (fixes.Count == 0) return null;

        var standard = fixes.Where(pair => !pair.Fix.Hotpatch).ToList();
        var threshold = standard.Count > 0 ? standard.Min(pair => pair.Ubr) : fixes.Min(pair => pair.Ubr);
        var kbs = fixes
            .Where(pair => standard.Count == 0 || !pair.Fix.Hotpatch)
            .Select(pair => pair.Fix.Kb)
            .Where(kb => !string.IsNullOrWhiteSpace(kb))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        var kbInstalled = fixes.Any(pair =>
            !string.IsNullOrWhiteSpace(pair.Fix.Kb) &&
            env.InstalledKbNumbers.Contains(pair.Fix.Kb, StringComparer.OrdinalIgnoreCase));

        if (env.Ubr >= threshold || kbInstalled)
            return new(IisPatchState.Patched, "Patched", "No action needed.",
                $"Windows build {env.Build}.{env.Ubr} includes the fix for build {threshold} or higher.");

        var kbText = kbs.Count > 0 ? $" ({string.Join(" or ", kbs.Take(2))})" : "";
        return new(IisPatchState.MissingPatch, "Missing a fix",
            $"Install the latest Windows update{kbText} or a newer one, then restart the whole computer. Restarting IIS alone is not enough.",
            $"Needs Windows build {env.Build}.{threshold} or higher. This computer runs {env.Build}.{env.Ubr}.");
    }

    private static FeedOutcome? EvaluateDotNetFeed(IisPatchEnvironment env, IisPatchFeedItem item)
    {
        var matching = MatchDotNetProducts(env, item.Products);
        var fixedVersions = matching
            .SelectMany(product => product.Fixes)
            .Select(fix => Version.TryParse(fix.Version, out var version) ? version : null)
            .Where(version => version is not null)
            .Select(version => version!)
            .Distinct()
            .ToList();
        if (fixedVersions.Count == 0) return null;

        var required = new List<(Version Installed, Version Needed)>();
        foreach (var installed in env.SystemWebVersions)
        {
            var needed = RequiredFeedVersion(installed, fixedVersions);
            if (needed is not null) required.Add((installed, needed));
        }
        if (required.Count == 0) return null;

        var old = required.Where(pair => pair.Installed < pair.Needed).ToList();
        if (old.Count == 0)
            return new(IisPatchState.Patched, "Patched", "No action needed.",
                $"System.Web.dll is at {string.Join(", ", env.SystemWebVersions.Select(version => version.ToString()))}.");

        var kbs = matching
            .SelectMany(product => product.Fixes)
            .Select(fix => fix.Kb)
            .Where(kb => !string.IsNullOrWhiteSpace(kb))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        var kbText = kbs.Count > 0 ? $" ({string.Join(" or ", kbs.Take(2))})" : "";
        var oldText = string.Join(", ", old.Select(pair => $"{pair.Installed} (needs {pair.Needed})"));
        return new(IisPatchState.MissingPatch, "Missing a fix",
            $"Install the latest .NET Framework update{kbText} in Windows Update, then restart the whole computer. Restarting IIS alone is not enough.",
            $"Old System.Web.dll version(s) found: {oldText}.");
    }

    private static List<IisPatchFeedProduct> MatchDotNetProducts(
        IisPatchEnvironment env, IReadOnlyList<IisPatchFeedProduct> products)
    {
        var list = products.ToList();
        foreach (var token in PlatformTokens(env))
        {
            var hits = list
                .Where(product => product.Platform.Contains(token, StringComparison.OrdinalIgnoreCase))
                .ToList();
            if (hits.Count > 0) return hits;
        }
        return list;
    }

    private static List<string> PlatformTokens(IisPatchEnvironment env)
    {
        var tokens = new List<string>();
        var platform = PlatformName(env);
        if (!string.IsNullOrWhiteSpace(platform)) tokens.Add(platform);
        if (!string.IsNullOrWhiteSpace(env.DisplayVersion)) tokens.Add(env.DisplayVersion);
        if (env.InstallationType.StartsWith("Server", StringComparison.OrdinalIgnoreCase))
            tokens.Add("Server");
        else if (env.Build >= 22000)
            tokens.Add("Windows 11");
        else if (env.Build >= 10240)
            tokens.Add("Windows 10");
        return tokens;
    }

    private static string? PlatformName(IisPatchEnvironment env)
    {
        if (env.InstallationType.StartsWith("Server", StringComparison.OrdinalIgnoreCase))
        {
            return env.Build switch
            {
                14393 => "Windows Server 2016",
                17763 => "Windows Server 2019",
                20348 => "Windows Server 2022",
                26100 or 26200 => "Windows Server 2025",
                _ => null
            };
        }
        if (env.Build >= 22000)
        {
            return string.IsNullOrWhiteSpace(env.DisplayVersion)
                ? "Windows 11"
                : $"Windows 11 version {env.DisplayVersion}";
        }
        if (env.Build is 19044 or 19045)
        {
            return string.IsNullOrWhiteSpace(env.DisplayVersion)
                ? "Windows 10 version 22H2"
                : $"Windows 10 version {env.DisplayVersion}";
        }
        return env.Build switch
        {
            17763 => "Windows 10 version 1809",
            14393 => "Windows 10 version 1607",
            _ => null
        };
    }

    private static Version? RequiredFeedVersion(Version installed, IReadOnlyList<Version> fixedVersions)
    {
        IEnumerable<Version> candidates;
        if (installed.Major == 2)
        {
            candidates = fixedVersions.Where(version => version.Major == 2);
        }
        else if (installed.Major == 4 && installed.Minor < 8)
        {
            candidates = fixedVersions.Where(version => version.Major == 4 && version.Minor < 8);
        }
        else if (installed.Major == 4 && installed.Minor == 8)
        {
            candidates = installed.Build < 9000
                ? fixedVersions.Where(version => version.Major == 4 && version.Minor == 8 && version.Build < 9000)
                : fixedVersions.Where(version => version.Major == 4 && version.Minor == 8 && version.Build >= 9000);
        }
        else if (installed.Major == 4 && installed.Minor > 8)
        {
            candidates = fixedVersions.Where(version => version.Major == 4 && version.Minor >= installed.Minor);
        }
        else
        {
            candidates = fixedVersions.Where(version => version.Major == installed.Major && version.Minor == installed.Minor);
        }
        var list = candidates.ToList();
        return list.Count == 0 ? null : list.Min();
    }

    private static IisPatchVulnerability CheckIis(IisPatchEnvironment env, FixedBuilds? fix, bool hotpatch)
    {
        const string title = "IIS login bypass and code run (CVE-2026-105519)";
        const string what = "An attacker can get past website login or access rules. In some setups they can run their own code on the server.";
        const string exploited = "Yes. Attacks seen in the wild.";

        if (!env.IisInstalled)
            return Row(CveIis, title, what, exploited, "Critical", IisPatchState.NotInstalled,
                "Not installed", "No action needed.", "IIS is not installed on this computer.", "8.1");
        if (fix is null)
            return Row(CveIis, title, what, exploited, "Critical", IisPatchState.NoFixListed,
                "No fix listed",
                "Keep the server off the internet and plan to upgrade or replace it.",
                $"Microsoft lists no fix for Windows build {env.Build}.", "8.1");
        if (env.Ubr >= fix.Dec10Fixed || hotpatch)
            return Row(CveIis, title, what, exploited, "Critical", IisPatchState.Patched,
                "Patched", "No action needed.",
                $"Windows build {env.Build}.{env.Ubr} includes the fix for build {fix.Dec10Fixed} or higher.", "8.1");

        return Row(CveIis, title, what, exploited, "Critical", IisPatchState.MissingPatch,
            "Missing a fix",
            $"Install the 10 December 2026 Windows update ({fix.KbDec10}) or a newer one, then restart the whole computer. Restarting IIS alone is not enough.",
            $"Needs Windows build {env.Build}.{fix.Dec10Fixed} or higher. This computer runs {env.Build}.{env.Ubr}.", "8.1");
    }

    private static IisPatchVulnerability CheckHttpSys(IisPatchEnvironment env, FixedBuilds? fix, bool hotpatch)
    {
        const string title = "HTTP.sys memory leak, \"iis2bleed\" (CVE-2026-145705)";
        const string what = "Can leak parts of server memory, such as web.config, to an attacker over HTTP/2 or HTTP/3.";
        const string exploited = "Yes. Exploits seen in the wild.";

        if (!env.IisInstalled)
            return Row(CveHttpSys, title, what, exploited, "Important", IisPatchState.NotInstalled,
                "Not installed", "No action needed.", "IIS is not installed on this computer.", "7.5");
        if (fix is null)
            return Row(CveHttpSys, title, what, exploited, "Important", IisPatchState.NoFixListed,
                "No fix listed",
                "Keep the server off the internet, or turn off HTTP/2 and HTTP/3, and plan to upgrade.",
                $"Microsoft lists no fix for Windows build {env.Build}.", "7.5");

        var fixedUbr = fix.Dec8Fixed ?? fix.Dec10Fixed;
        if ((fixedUbr is { } threshold && env.Ubr >= threshold) || hotpatch)
            return Row(CveHttpSys, title, what, exploited, "Important", IisPatchState.Patched,
                "Patched", "No action needed.",
                $"Windows build {env.Build}.{env.Ubr} includes the fix for build {fixedUbr} or higher.", "7.5");

        var fixText = fix.Dec8Fixed is not null
            ? $"Install the 8 December 2026 Windows update ({fix.KbDec8}) or the 10 December 2026 update ({fix.KbDec10}), then restart the whole computer."
            : $"Install the 10 December 2026 Windows update ({fix.KbDec10}) or a newer one, then restart the whole computer.";
        return Row(CveHttpSys, title, what, exploited, "Important", IisPatchState.MissingPatch,
            "Missing a fix", fixText,
            $"Needs Windows build {env.Build}.{fixedUbr} or higher. This computer runs {env.Build}.{env.Ubr}.", "7.5");
    }

    private static IisPatchVulnerability CheckAspNet(IisPatchEnvironment env, FixedBuilds? fix)
    {
        const string title = "ASP.NET code run, \"NemesIIS\" (CVE-2026-142748)";
        const string what = "An attacker can run their own code on the server through ASP.NET without signing in.";
        const string exploited = "Yes. Attacks seen in the wild.";

        if (!env.IisInstalled)
            return Row(CveAspNet, title, what, exploited, "Critical", IisPatchState.NotInstalled,
                "Not installed", "No action needed.", "IIS is not installed on this computer.", "9.8");
        if (env.SystemWebVersions.Count == 0)
            return Row(CveAspNet, title, what, exploited, "Critical", IisPatchState.NotInstalled,
                "Not installed", "No action needed.", "ASP.NET is not installed on this computer.", "9.8");
        if (fix is null)
            return Row(CveAspNet, title, what, exploited, "Critical", IisPatchState.NoFixListed,
                "No fix listed",
                "Keep the server off the internet and plan to upgrade or replace it.",
                $"Microsoft lists no fix for Windows build {env.Build}.", "9.8");

        var old = env.SystemWebVersions
            .Where(version => version < RequiredSystemWeb(version, fix, env.Build))
            .ToList();
        if (old.Count == 0)
            return Row(CveAspNet, title, what, exploited, "Critical", IisPatchState.Patched,
                "Patched", "No action needed.",
                $"System.Web.dll is at {string.Join(", ", env.SystemWebVersions.Select(v => v.ToString()))}.", "9.8");

        var oldText = string.Join(", ", old.Select(v => v.ToString()));
        return Row(CveAspNet, title, what, exploited, "Critical", IisPatchState.MissingPatch,
            "Missing a fix",
            $"Install the 8 December 2026 .NET Framework update ({fix.NetKb}), then restart the whole computer. Restarting IIS alone is not enough.",
            $"Old System.Web.dll version(s) found: {oldText}. Install the update for every .NET Framework version on this server.", "9.8");
    }

    private static Version RequiredSystemWeb(Version current, FixedBuilds fix, int build)
    {
        if (current.Major == 2)
            return new Version(2, 0, 50727, fix.Net2Fixed ?? 0);
        if (current < new Version(4, 8))
            return new Version(4, 7, 4152, 0);
        if (current.Build < 9000)
            return new Version(4, 8, 4813, 0);
        if (build == 26300)
            return new Version(4, 8, 10011, 0);
        return new Version(4, 8, 9366, 0);
    }

    private static IisPatchVulnerability Row(
        string cve, string title, string what, string exploited, string severity,
        IisPatchState state, string statusText, string fixText, string detail,
        string cvssScore = "", string cvssVector = "") =>
        new()
        {
            Cve = cve,
            CvssDisplay = FormatCvssDisplay(cvssScore, severity),
            CvssScore = cvssScore,
            CvssVector = cvssVector,
            Title = title,
            WhatItDoes = what,
            Exploited = exploited,
            Severity = severity,
            State = state,
            StatusText = statusText,
            FixText = fixText,
            Detail = detail
        };

    internal static string FormatCvssDisplay(string? cvssScore, string? severity)
    {
        var sev = string.IsNullOrWhiteSpace(severity) ? "Unknown" : severity.Trim();
        var score = (cvssScore ?? "").Trim();
        return score.Length > 0 ? $"{score} ({sev})" : sev;
    }

    private static bool HasKb(IisPatchEnvironment env, params string[] kbNumbers) =>
        env.InstalledKbNumbers.Any(kb => kbNumbers.Contains(kb, StringComparer.OrdinalIgnoreCase));

    private static FixedBuilds? FixedFor(IisPatchEnvironment env)
    {
        var isServer2025 = env.Build == 26100 &&
            env.InstallationType.StartsWith("Server", StringComparison.OrdinalIgnoreCase);
        return (env.Build, isServer2025) switch
        {
            (14393, _) => new(8990, null, 9784, "KB5143581", "", "KB5134786, or KB5137295 with .NET 4.8"),
            (17763, _) => new(9077, 9623, 9625, "KB5143582", "KB5134640", "KB5137290 or KB5137289"),
            (20348, _) => new(9192, 6016, 6019, "KB5143584", "KB5133464", "KB5137284 or KB5137287"),
            (26100, true) => new(9192, 34029, 34034, "KB5143580", "KB5134635", "KB5137282"),
            (19044, _) => new(9192, 7940, 7943, "KB5143583", "KB5134642", "KB5137288 or KB5137285"),
            (19045, _) => new(9192, 7940, 7943, "KB5143583", "KB5134642", "KB5137288 or KB5137285"),
            (26100, _) => new(9192, 10248, 10251, "KB5143579", "KB5135566", "KB5137282"),
            (26200, _) => new(9192, 10248, 10251, "KB5143579", "KB5135566", "KB5137282"),
            (26300, _) => new(9192, 10248, 10251, "KB5143579", "KB5135566", "KB5137299"),
            (28000, _) => new(9192, 3779, 3782, "KB5143578", "KB5135564", "KB5138063 and KB5137297"),
            _ => null
        };
    }

    /// <summary>Reads Windows build, IIS presence, pending restart, System.Web.dll versions and installed KBs.</summary>
    public static IisPatchEnvironment ReadEnvironment()
    {
        var product = "";
        var displayVersion = "";
        var installationType = "";
        var build = 0;
        var ubr = 0;

        try
        {
            using var key = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion");
            if (key is not null)
            {
                product = key.GetValue("ProductName") as string ?? "";
                displayVersion = key.GetValue("DisplayVersion") as string ?? "";
                installationType = key.GetValue("InstallationType") as string ?? "";
                var buildText = Convert.ToString(key.GetValue("CurrentBuildNumber") ?? key.GetValue("CurrentBuild"), CultureInfo.InvariantCulture);
                if (int.TryParse(buildText, NumberStyles.Integer, CultureInfo.InvariantCulture, out var parsedBuild))
                    build = parsedBuild;
                if (key.GetValue("UBR") is int ubrValue)
                    ubr = ubrValue;
            }
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            // The registry could not be read; the check reports what it can below.
        }

        return new IisPatchEnvironment
        {
            ProductName = product,
            DisplayVersion = displayVersion,
            InstallationType = installationType,
            Build = build,
            Ubr = ubr,
            IisInstalled = IisInstallationService.Check().Status == IisInstallationStatus.Installed,
            RestartPending = IsRestartPending(),
            SystemWebVersions = ReadSystemWebVersions(),
            InstalledKbNumbers = ReadInstalledKbNumbers()
        };
    }

    private static bool IsRestartPending()
    {
        try
        {
            using var cbs = Registry.LocalMachine.OpenSubKey(
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending");
            if (cbs is not null) return true;

            using var wu = Registry.LocalMachine.OpenSubKey(
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired");
            if (wu is not null) return true;

            using var session = Registry.LocalMachine.OpenSubKey(
                @"SYSTEM\CurrentControlSet\Control\Session Manager");
            if (session?.GetValue("PendingFileRenameOperations") is string[] renames && renames.Length > 0)
                return true;
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            // Cannot read the restart state; treat it as not pending.
        }
        return false;
    }

    private static IReadOnlyList<Version> ReadSystemWebVersions()
    {
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (string.IsNullOrWhiteSpace(windows))
            return Array.Empty<Version>();

        var roots = new[]
        {
            Path.Combine(windows, "Microsoft.NET", "Framework"),
            Path.Combine(windows, "Microsoft.NET", "Framework64"),
            Path.Combine(windows, "Microsoft.NET", "assembly", "GAC_MSIL", "System.Web"),
            Path.Combine(windows, "Microsoft.NET", "assembly", "GAC_32", "System.Web"),
            Path.Combine(windows, "Microsoft.NET", "assembly", "GAC_64", "System.Web")
        };

        var versions = new List<Version>();
        foreach (var root in roots)
        {
            if (!Directory.Exists(root)) continue;
            try
            {
                foreach (var dll in Directory.EnumerateFiles(root, "System.Web.dll", SearchOption.AllDirectories))
                {
                    var info = FileVersionInfo.GetVersionInfo(dll);
                    var version = new Version(info.FileMajorPart, info.FileMinorPart, info.FileBuildPart, info.FilePrivatePart);
                    if (!versions.Contains(version))
                        versions.Add(version);
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Skip a folder that cannot be read; other copies are still checked.
            }
        }
        return versions;
    }

    private static IReadOnlyList<string> ReadInstalledKbNumbers()
    {
        var found = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            using var packages = Registry.LocalMachine.OpenSubKey(
                @"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages");
            if (packages is not null)
            {
                foreach (var name in packages.GetSubKeyNames())
                {
                    var match = KbPattern().Match(name);
                    if (match.Success)
                        found.Add(match.Value.ToUpperInvariant());
                }
            }
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException)
        {
            // The package list could not be read; build-number checks still work.
        }
        return found.OrderBy(kb => kb, StringComparer.OrdinalIgnoreCase).ToList();
    }
}
