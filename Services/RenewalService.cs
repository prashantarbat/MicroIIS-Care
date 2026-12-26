using System.Globalization;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

/// <summary>
/// Builds the read-only renewal posture: which certificate serves each HTTPS binding, when it
/// expires, and whether it falls inside the review window.
///
/// Expiry is taken from IIS binding data (LocalMachine certificate) or the CCS store file, and falls
/// back to the last TLS probe when neither reported one. The probe is only as fresh as the last run:
/// a row that needed the probe says so. Nothing here renews, stages a PFX, or reads a credential.
/// </summary>
public static class RenewalService
{
    /// <summary>Review window. Display only: it is not written to IIS or treated as policy.</summary>
    public static readonly TimeSpan Window = TimeSpan.FromDays(30);

    public static IReadOnlyList<RenewalRow> Build(
        IReadOnlyList<BindingRecord> bindings,
        IReadOnlyList<CcsBindingResolution> ccsRows,
        IReadOnlyList<CcsCertificateFile> ccsFiles,
        DateTime now,
        int windowDays = 30,
        RenewalHandoffInventory? handoff = null)
    {
        var window = TimeSpan.FromDays(Math.Clamp(windowDays, 1, 365));
        var files = ccsFiles
            .GroupBy(f => f.FileName, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        var resolutions = ccsRows
            .GroupBy(r => $"{r.SiteName}|{r.BindingInformation}", StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        var rows = new List<RenewalRow>(bindings.Count);

        foreach (var binding in bindings)
        {
            var usesCcs = (binding.SslFlags & 2) != 0;
            CcsBindingResolution? resolution = null;
            if (usesCcs)
                resolutions.TryGetValue($"{binding.SiteName}|{binding.BindingInformation}", out resolution);

            var (servedBy, certificate, expiry) = usesCcs
                ? DescribeCcs(binding, resolution, files)
                : DescribeLocalMachine(binding);

            var fromProbe = false;
            if (expiry is null && ParseProbeExpiry(binding.LiveTlsExpiry) is { } probeExpiry)
            {
                expiry = probeExpiry;
                fromProbe = true;
            }

            var expiresText = expiry is { } date ? date.ToString("yyyy-MM-dd") : "unknown";
            if (fromProbe)
                expiresText += " (probe)";

            var (daysLeft, due, verdict, rank, sortDays) =
                Classify(expiry, binding.CertificateStatus, usesCcs, resolution, now, window);

            var (handoffStatus, handoffReady) = DescribeHandoff(binding.HostName, handoff);

            rows.Add(new RenewalRow
            {
                SiteName = binding.SiteName,
                BindingInformation = binding.BindingInformation,
                HostName = binding.DisplayHost,
                ServedBy = servedBy,
                Certificate = certificate,
                Expires = expiresText,
                DaysLeft = daysLeft,
                Due = due,
                ProbeExpiry = binding.LiveTlsExpiry,
                Verdict = verdict,
                Handoff = handoffStatus,
                HandoffReady = handoffReady,
                UsesCcs = usesCcs,
                SortRank = rank,
                SortDays = sortDays
            });
        }

        return rows
            .OrderBy(r => r.SortRank)
            .ThenBy(r => r.SortDays)
            .ThenBy(r => r.SiteName, StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private static (string Status, bool Ready) DescribeHandoff(string hostName, RenewalHandoffInventory? handoff)
    {
        var host = (hostName ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        if (host.Length == 0)
            return ("(no host name)", false);

        if (handoff is null)
            return ("Not checked", false);

        if (!handoff.FolderExists)
            return ("No handoff folder", false);

        if (RenewalHandoffService.FindForHost(handoff, host) is { } candidate)
            return ($"Ready: {candidate.FileName} (exp {candidate.Expires})", true);

        var expected = CcsService.CcsFileNameForHost(host);
        var exact = handoff.Files.FirstOrDefault(f => f.FileName.Equals(expected, StringComparison.OrdinalIgnoreCase));
        if (exact is not null)
            return ($"Not usable: {exact.Status}", false);

        return ("None", false);
    }

    /// <summary>
    /// A CCS binding carries no thumbprint: the certificate is resolved from the store by host name,
    /// so the store file (and its expiry) is the only honest answer.
    /// </summary>
    private static (string ServedBy, string Certificate, DateTime? Expiry) DescribeCcs(
        BindingRecord binding,
        CcsBindingResolution? resolution,
        IReadOnlyDictionary<string, CcsCertificateFile> files)
    {
        if (resolution is { ResolvedFile.Length: > 0 } && files.TryGetValue(resolution.ResolvedFile, out var file))
        {
            return ("CCS store file", $"{file.FileName} ({Short(file.Thumbprint)})", ParseDate(file.Expires));
        }

        var expected = resolution?.ExpectedFile is { Length: > 0 } name
            ? name
            : CcsService.CcsFileNameForHost(binding.HostName);

        return (
            "CCS store file",
            expected.Length > 0 ? $"{expected} (no readable file)" : "(no host name or file)",
            null);
    }

    private static (string ServedBy, string Certificate, DateTime? Expiry) DescribeLocalMachine(BindingRecord binding)
    {
        if (binding.CertificateThumbprint.Length == 0)
            return ("LocalMachine (none assigned)", "(no certificate assigned)", null);

        var subject = binding.CertificateSubject.Length > 0 ? binding.CertificateSubject : "(no subject read)";
        return ("LocalMachine certificate", $"{subject} ({Short(binding.CertificateThumbprint)})", ParseDate(binding.CertificateExpiry));
    }

    /// <summary>
    /// Turns an expiry into the display verdict. Zero is "expires today" and still inside the window;
    /// anything IIS already called expired or due is due even when it reported no date.
    /// </summary>
    private static (string DaysLeft, string Due, string Verdict, int Rank, int SortDays) Classify(
        DateTime? expiry,
        string iisCertificateStatus,
        bool usesCcs,
        CcsBindingResolution? resolution,
        DateTime now,
        TimeSpan window)
    {
        if (expiry is { } date)
        {
            var days = (date.Date - now.Date).Days;
            var daysLeft = days switch
            {
                < 0 => $"expired {-days} day(s) ago",
                0 => "expires today",
                _ => days.ToString(CultureInfo.InvariantCulture)
            };

            if (days < 0)
                return (daysLeft, "Yes", $"Expired {date:yyyy-MM-dd} — renew now", 0, days);

            if (days <= window.TotalDays)
                return (daysLeft, "Yes", $"Expires in {days} day(s) — inside the {window.TotalDays:0}-day window", 1, days);

            return (daysLeft, "No", $"{days} day(s) remaining", 3, days);
        }

        // No date anywhere. IIS can still have called the certificate expired or due from a value
        // this tool did not read; only its two due statuses are treated as due, so a missing or
        // unread certificate is not quietly called due.
        var iisDue = IisDueStatus(iisCertificateStatus, usesCcs);
        if (iisDue.Rank >= 0)
            return ("unknown", "Yes", iisDue.Verdict, iisDue.Rank, int.MaxValue);

        if (usesCcs && resolution is { Ok: false })
        {
            var verdict = resolution.Status.Length > 0
                ? resolution.Status
                : "The CCS store file could not be resolved";
            return ("unknown", "Unknown", verdict, 2, int.MaxValue);
        }

        return ("unknown", "Unknown", "No expiry read from IIS, the CCS store file or a TLS probe", 2, int.MaxValue);
    }

    private static (int Rank, string Verdict) IisDueStatus(string status, bool usesCcs)
    {
        if (usesCcs)
            return (-1, "");

        if (status == "Expired")
            return (0, "IIS reports the assigned certificate is expired");

        if (status.StartsWith("Expires within", StringComparison.Ordinal))
            return (1, $"IIS reports the assigned certificate {status.ToLowerInvariant()}");

        return (-1, "");
    }

    private static DateTime? ParseDate(string value) =>
        DateTime.TryParseExact(value, "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.None, out var date)
            ? date
            : null;

    /// <summary>The probe writes "expires in 12 day(s) (2026-01-02)"; the date in brackets is what matters.</summary>
    private static DateTime? ParseProbeExpiry(string value)
    {
        // The phrase itself contains "day(s)", so take the last bracket: that is the date one.
        var open = value.LastIndexOf('(');
        var close = value.LastIndexOf(')');
        if (open < 0 || close <= open)
            return null;

        return ParseDate(value.Substring(open + 1, close - open - 1).Trim());
    }

    private static string Short(string thumbprint) =>
        thumbprint.Length > 16 ? thumbprint[..16] + "…" : thumbprint;

    public static string Describe(IReadOnlyList<RenewalRow> rows, int windowDays = 30)
    {
        if (rows.Count == 0)
            return "Certificates to renew have not been checked yet.";

        var due = rows.Count(r => r.Due == "Yes");
        var unknown = rows.Count(r => r.Due == "Unknown");
        var probed = rows.Count(r => r.ProbeExpiry.Length > 0);
        var handoffReady = rows.Count(r => r.HandoffReady);

        return $"{rows.Count} secure website address(es) found: {due} need a new certificate now, " +
               $"{unknown} have no end date, {handoffReady} have a new file ready to use. " +
               $"{probed} were checked from the visitor side. MICRO warns you {Math.Clamp(windowDays, 1, 365)} day(s) before a certificate ends.";
    }
}
