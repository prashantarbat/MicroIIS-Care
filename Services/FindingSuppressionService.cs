using System.Text.Json;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

/// <summary>
/// Reads and writes accepted risks for findings. Suppressions are keyed by category and target,
/// carry a reason and a review date, and are checked against the current time on every refresh.
/// An expired suppression is kept in the file for the audit but no longer hides the finding.
/// </summary>
public sealed class FindingSuppressionService
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true
    };

    private readonly string _filePath;

    public FindingSuppressionService(string? filePath = null) =>
        _filePath = filePath ?? DefaultFilePath;

    public static string DefaultFilePath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "MICRON",
        "IIS-SSL-Manager",
        "finding-suppressions.json");

    public string FilePath => _filePath;

    /// <summary>A stable key: the category and target, trimmed and compared without case.</summary>
    public static string Key(HealthFinding finding) =>
        Normalize(finding.Category) + "\u001f" + Normalize(finding.Target);

    public static bool IsActive(FindingSuppression suppression, DateTime utcNow) =>
        suppression.ReviewUtc > utcNow;

    /// <summary>Marks each finding with its active or expired suppression. Nothing is hidden here.</summary>
    public static void Annotate(
        IReadOnlyList<HealthFinding> findings,
        IReadOnlyList<FindingSuppression> suppressions,
        DateTime utcNow)
    {
        var byKey = suppressions
            .GroupBy(s => s.Key, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => g.OrderByDescending(s => s.CreatedUtc).First(), StringComparer.Ordinal);

        foreach (var finding in findings)
        {
            finding.SuppressionActive = false;
            finding.SuppressionText = "";

            if (!byKey.TryGetValue(Key(finding), out var suppression))
                continue;

            var review = suppression.ReviewUtc.ToLocalTime().ToString("yyyy-MM-dd");
            if (IsActive(suppression, utcNow))
            {
                finding.SuppressionActive = true;
                finding.SuppressionText = $"Review by {review}: {suppression.Reason}";
            }
            else
            {
                finding.SuppressionText = $"Suppression expired {review}";
            }
        }
    }

    public (IReadOnlyList<FindingSuppression> Suppressions, string Error) Load()
    {
        if (!File.Exists(_filePath))
            return (Array.Empty<FindingSuppression>(), "");

        try
        {
            var list = JsonSerializer.Deserialize<List<FindingSuppression>>(File.ReadAllText(_filePath), JsonOptions) ?? [];
            return (list.OrderBy(s => s.Category, StringComparer.OrdinalIgnoreCase)
                .ThenBy(s => s.Target, StringComparer.OrdinalIgnoreCase)
                .ToList(), "");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return (Array.Empty<FindingSuppression>(), $"Could not read {Path.GetFileName(_filePath)}: {ex.Message}");
        }
    }

    /// <summary>Writes the list, replacing the file only after the new content is complete.</summary>
    public (bool Ok, string Error) Save(IReadOnlyList<FindingSuppression> suppressions)
    {
        try
        {
            var folder = Path.GetDirectoryName(_filePath);
            if (!string.IsNullOrWhiteSpace(folder))
                Directory.CreateDirectory(folder);

            var temporary = _filePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                File.WriteAllText(temporary, JsonSerializer.Serialize(
                    suppressions.OrderBy(s => s.CreatedUtc).ToList(), JsonOptions));
                File.Move(temporary, _filePath, overwrite: true);
            }
            finally
            {
                if (File.Exists(temporary))
                    File.Delete(temporary);
            }

            return (true, "");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return (false, ex.Message);
        }
    }

    /// <summary>Adds the suppression, replacing an earlier one for the same finding.</summary>
    public (bool Ok, string Error) Add(HealthFinding finding, string reason, DateTime reviewUtc, string user)
    {
        var (existing, loadError) = Load();
        if (loadError.Length > 0)
            return (false, loadError);

        var key = Key(finding);
        var list = existing.Where(s => !string.Equals(s.Key, key, StringComparison.Ordinal)).ToList();
        list.Add(new FindingSuppression(
            key,
            finding.Category,
            finding.Target,
            reason.Trim(),
            reviewUtc,
            DateTime.UtcNow,
            user));

        return Save(list);
    }

    /// <summary>Removes the suppression for one finding.</summary>
    public (bool Ok, string Error) Remove(HealthFinding finding)
    {
        var (existing, loadError) = Load();
        if (loadError.Length > 0)
            return (false, loadError);

        var key = Key(finding);
        var list = existing.Where(s => !string.Equals(s.Key, key, StringComparison.Ordinal)).ToList();
        return list.Count == existing.Count ? (true, "") : Save(list);
    }

    private static string Normalize(string value) => value.Trim().ToUpperInvariant();
}
