using System.Text.Json;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

/// <summary>
/// Saves a baseline of IIS bindings, their TLS flags and certificates, HTTP.sys SSL mappings and
/// CCS settings, then compares the server with it. The file holds no passwords and no certificate
/// private data. A missing value and an empty string compare equal, so the report shows real changes.
/// </summary>
public sealed class BaselineService
{
    private const int CurrentVersion = 1;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNameCaseInsensitive = true
    };

    private readonly string _filePath;

    public BaselineService(string? filePath = null) =>
        _filePath = filePath ?? DefaultFilePath;

    public static string DefaultFilePath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "MICRON",
        "IIS-SSL-Manager",
        "baseline.json");

    public string FilePath => _filePath;

    public bool Exists => File.Exists(_filePath);

    /// <summary>Takes the current server state as a baseline. Nothing is written here.</summary>
    public BaselineSnapshot Capture(
        IReadOnlyList<BindingRecord> httpsBindings,
        IReadOnlyList<PlainHttpBinding> httpBindings,
        IReadOnlyList<HttpSysSslMapping> mappings,
        CcsState ccs,
        DateTime? capturedUtc = null,
        string? machine = null) =>
        new(
            CurrentVersion,
            capturedUtc ?? DateTime.UtcNow,
            machine ?? Environment.MachineName,
            httpsBindings
                .Select(b => new BaselineBinding(
                    b.SiteName,
                    b.Protocol,
                    b.BindingInformation,
                    b.SslFlags,
                    Normalize(b.CertificateThumbprint),
                    b.CertificateStore))
                .OrderBy(b => b.SiteName, StringComparer.OrdinalIgnoreCase)
                .ThenBy(b => b.BindingInformation, StringComparer.OrdinalIgnoreCase)
                .ToList(),
            mappings
                .Select(m => new BaselineMapping(
                    m.Key,
                    m.Kind.ToString(),
                    Normalize(m.CertificateThumbprint),
                    m.StoreName))
                .OrderBy(m => m.Key, StringComparer.OrdinalIgnoreCase)
                .ToList(),
            httpBindings
                .Select(b => $"{b.SiteName}|{b.BindingInformation}")
                .Order(StringComparer.OrdinalIgnoreCase)
                .ToList(),
            new BaselineCcs(
                ccs.Availability.ToString(),
                ccs.StorePath,
                ccs.IdentityName,
                ccs.HasSharePassword,
                ccs.HasPrivateKeyPassword));

    /// <summary>Writes the baseline as JSON. It replaces the previous baseline only after the write succeeds.</summary>
    public (bool Ok, string Error) Save(BaselineSnapshot snapshot)
    {
        try
        {
            var folder = Path.GetDirectoryName(_filePath);
            if (!string.IsNullOrWhiteSpace(folder))
                Directory.CreateDirectory(folder);

            var temporary = _filePath + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                File.WriteAllText(temporary, JsonSerializer.Serialize(snapshot, JsonOptions));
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

    /// <summary>Reads the saved baseline. No file means no baseline, which is not an error.</summary>
    public (BaselineSnapshot? Snapshot, string Error) Load()
    {
        if (!File.Exists(_filePath))
            return (null, "");

        try
        {
            var snapshot = JsonSerializer.Deserialize<BaselineSnapshot>(File.ReadAllText(_filePath), JsonOptions);
            return snapshot is null
                ? (null, $"{Path.GetFileName(_filePath)} contains no baseline.")
                : (snapshot, "");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return (null, $"Could not read {Path.GetFileName(_filePath)}: {ex.Message}");
        }
    }

    /// <summary>
    /// Compares the baseline with the current state. Each setting that differs becomes one row, so
    /// a changed certificate and a changed SSL flag are separate findings on the same binding.
    /// </summary>
    public BaselineDriftReport Compare(
        BaselineSnapshot baseline,
        IReadOnlyList<BindingRecord> httpsBindings,
        IReadOnlyList<PlainHttpBinding> httpBindings,
        IReadOnlyList<HttpSysSslMapping> mappings,
        CcsState ccs)
    {
        var current = Capture(httpsBindings, httpBindings, mappings, ccs);
        var rows = new List<BaselineDriftRow>();

        CompareBindings(baseline.Bindings, current.Bindings, rows);
        CompareMappings(baseline.Mappings, current.Mappings, rows);
        CompareHttpBindings(baseline.PlainHttpBindings, current.PlainHttpBindings, rows);
        CompareCcs(baseline.Ccs, current.Ccs, rows);

        var added = rows.Count(r => r.Change == "Added");
        var removed = rows.Count(r => r.Change == "Removed");
        var changed = rows.Count(r => r.Change == "Changed");
        var summary = rows.Count == 0
            ? $"No drift. The server matches the baseline saved {baseline.SavedUtc.ToLocalTime():yyyy-MM-dd HH:mm}."
            : $"{rows.Count} drift item(s) against the baseline saved {baseline.SavedUtc.ToLocalTime():yyyy-MM-dd HH:mm}: " +
              $"{added} added, {removed} removed, {changed} changed.";

        return new BaselineDriftReport(_filePath, baseline.SavedUtc, baseline.Machine, rows, summary);
    }

    private static void CompareBindings(
        IReadOnlyList<BaselineBinding> before,
        IReadOnlyList<BaselineBinding> after,
        List<BaselineDriftRow> rows)
    {
        var beforeMap = before.ToDictionary(BindingKey, StringComparer.OrdinalIgnoreCase);
        var afterMap = after.ToDictionary(BindingKey, StringComparer.OrdinalIgnoreCase);

        foreach (var key in beforeMap.Keys.Union(afterMap.Keys, StringComparer.OrdinalIgnoreCase)
                     .OrderBy(k => k, StringComparer.OrdinalIgnoreCase))
        {
            beforeMap.TryGetValue(key, out var old);
            afterMap.TryGetValue(key, out var now);

            if (now is null)
            {
                rows.Add(Row("Binding", key, "Removed", DescribeBinding(old!), ""));
                continue;
            }

            if (old is null)
            {
                rows.Add(Row("Binding", key, "Added", "", DescribeBinding(now)));
                continue;
            }

            if (old.SslFlags != now.SslFlags)
                rows.Add(Row("TLS flags", key, "Changed", DescribeFlags(old.SslFlags), DescribeFlags(now.SslFlags)));

            if (!Equals(old.Thumbprint, now.Thumbprint))
                rows.Add(Row("Certificate", key, "Changed", Show(old.Thumbprint), Show(now.Thumbprint)));

            if (!Equals(old.Store, now.Store))
                rows.Add(Row("Certificate store", key, "Changed", Show(old.Store), Show(now.Store)));
        }
    }

    private static void CompareMappings(
        IReadOnlyList<BaselineMapping> before,
        IReadOnlyList<BaselineMapping> after,
        List<BaselineDriftRow> rows)
    {
        var beforeMap = before.ToDictionary(m => m.Key, StringComparer.OrdinalIgnoreCase);
        var afterMap = after.ToDictionary(m => m.Key, StringComparer.OrdinalIgnoreCase);

        foreach (var key in beforeMap.Keys.Union(afterMap.Keys, StringComparer.OrdinalIgnoreCase)
                     .OrderBy(k => k, StringComparer.OrdinalIgnoreCase))
        {
            beforeMap.TryGetValue(key, out var old);
            afterMap.TryGetValue(key, out var now);

            if (now is null)
            {
                rows.Add(Row("HTTP.sys mapping", key, "Removed", DescribeMapping(old!), ""));
                continue;
            }

            if (old is null)
            {
                rows.Add(Row("HTTP.sys mapping", key, "Added", "", DescribeMapping(now)));
                continue;
            }

            if (!Equals(old.Thumbprint, now.Thumbprint))
                rows.Add(Row("HTTP.sys certificate", key, "Changed", Show(old.Thumbprint), Show(now.Thumbprint)));

            if (!Equals(old.Store, now.Store))
                rows.Add(Row("HTTP.sys store", key, "Changed", Show(old.Store), Show(now.Store)));
        }
    }

    private static void CompareHttpBindings(
        IReadOnlyList<string> before,
        IReadOnlyList<string> after,
        List<BaselineDriftRow> rows)
    {
        var beforeSet = before.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var afterSet = after.ToHashSet(StringComparer.OrdinalIgnoreCase);

        foreach (var key in beforeSet.Union(afterSet, StringComparer.OrdinalIgnoreCase)
                     .OrderBy(k => k, StringComparer.OrdinalIgnoreCase))
        {
            if (!afterSet.Contains(key))
                rows.Add(Row("Plain HTTP binding", key, "Removed", key, ""));
            else if (!beforeSet.Contains(key))
                rows.Add(Row("Plain HTTP binding", key, "Added", "", key));
        }
    }

    private static void CompareCcs(BaselineCcs before, BaselineCcs after, List<BaselineDriftRow> rows)
    {
        AddIfChanged(rows, "CCS state", "Availability", before.Availability, after.Availability);
        AddIfChanged(rows, "CCS settings", "Store path", before.StorePath, after.StorePath);
        AddIfChanged(rows, "CCS settings", "Identity", before.IdentityName, after.IdentityName);
        AddIfChanged(rows, "CCS settings", "Share password", YesNo(before.HasSharePassword), YesNo(after.HasSharePassword));
        AddIfChanged(rows, "CCS settings", "Private-key password", YesNo(before.HasPrivateKeyPassword), YesNo(after.HasPrivateKeyPassword));
    }

    private static void AddIfChanged(List<BaselineDriftRow> rows, string category, string target, string before, string after)
    {
        if (!Equals(before, after))
            rows.Add(Row(category, target, "Changed", Show(before), Show(after)));
    }

    private static BaselineDriftRow Row(string category, string target, string change, string before, string after) =>
        new()
        {
            Category = category,
            Target = target,
            Change = change,
            Before = before,
            After = after
        };

    private static string BindingKey(BaselineBinding binding) =>
        $"{binding.SiteName} ({binding.Protocol}) {binding.BindingInformation}";

    private static string DescribeBinding(BaselineBinding binding)
    {
        var flags = binding.Protocol.Equals("https", StringComparison.OrdinalIgnoreCase)
            ? $" {DescribeFlags(binding.SslFlags)}"
            : "";
        return $"{binding.SiteName} {binding.Protocol} {binding.BindingInformation}{flags}";
    }

    private static string DescribeFlags(int flags)
    {
        var sni = (flags & 1) != 0;
        var ccs = (flags & 2) != 0;
        return ccs
            ? sni ? $"{flags} (CCS + SNI)" : $"{flags} (CCS)"
            : sni ? $"{flags} (SNI)" : $"{flags} (IP-based)";
    }

    private static string DescribeMapping(BaselineMapping mapping) =>
        $"{mapping.Kind} {mapping.Key}";

    private static string YesNo(bool value) => value ? "Yes" : "No";

    private static string Show(string value) => string.IsNullOrWhiteSpace(value) ? "(none)" : value;

    private static string Normalize(string value) => value.Trim().ToUpperInvariant();
}
