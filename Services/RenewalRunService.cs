using System.Security;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

/// <summary>
/// Outcome of writing a planned renewal into the store. Result carries the backup record that undoes
/// it; FileName, Thumbprint and Expiry are what was written, so the probe can be compared with it.
/// </summary>
public sealed record RenewalCommit(
    bool Ok,
    CcsFileResult Result,
    string FileName,
    string Thumbprint,
    string Expiry);

/// <summary>
/// Builds the dry-run plan for one binding's renewal and, on request, commits it: where the
/// certificate comes from, whether it is usable, and the steps a commit takes. Planning writes
/// nothing and starts no client.
///
/// A CCS binding is renewed by writing one validated store file behind its backup record. A binding
/// served from a LocalMachine certificate is renewed by importing the PFX into LocalMachine\My and
/// assigning it to the binding, which records a binding backup first. Either way the commit rebuilds
/// the plan, so a write only follows a plan that is still ready.
/// </summary>
public sealed class RenewalRunService
{
    private readonly CcsFileService _files;
    private readonly LocalRenewalService _local;

    public RenewalRunService(CcsFileService? files = null, LocalRenewalService? local = null, BackupService? backupService = null)
    {
        _files = files ?? new CcsFileService(backupService);
        _local = local ?? new LocalRenewalService(backupService: backupService);
    }

    public RenewalRun Preview(RenewalRow row, CcsState ccs, IRenewalProvider provider, SecureString? pfxPassword = null)
    {
        var (plan, _, pfx) = Build(row, ccs, provider, pfxPassword);
        pfx?.Certificate?.Dispose();
        return plan;
    }

    /// <summary>
    /// Writes the plan's PFX to the CCS store with its recorded backup. The plan is rebuilt first, so
    /// a write can only follow a ready plan and the PFX is checked against the store as it is now
    /// rather than as it was when the operator confirmed.
    /// </summary>
    public RenewalCommit Commit(RenewalRow row, CcsState ccs, IRenewalProvider provider, SecureString? pfxPassword = null)
    {
        var (plan, file, _) = Build(row, ccs, provider, pfxPassword);
        if (!plan.Ready || file is null)
            return Fail(plan.Error);

        var result = _files.Apply(file);
        return new RenewalCommit(result.Ok, result, file.FileName, file.Thumbprint, file.Expiry);
    }

    /// <summary>
    /// Imports the plan's PFX into the machine store and assigns it to the binding, which records a
    /// binding backup first. The plan is rebuilt first for the same reason as a store write: a
    /// certificate that is no longer ready must not be imported.
    /// </summary>
    public LocalRenewalResult CommitLocal(
        RenewalRow row,
        CcsState ccs,
        IRenewalProvider provider,
        BindingRecord binding,
        SecureString? pfxPassword = null)
    {
        var (plan, _, pfx) = Build(row, ccs, provider, pfxPassword);

        try
        {
            if (!plan.Ready || pfx is null)
                return new LocalRenewalResult(false, plan.Error, "", null, "", "", false);

            return _local.Commit(binding, pfx.PfxPath, pfx.Thumbprint, pfxPassword);
        }
        finally
        {
            pfx?.Certificate?.Dispose();
        }
    }

    /// <summary>
    /// One report line: the certificate the server presented, compared with the one just written. A
    /// probe that did not complete says so; a different thumbprint points at IIS's cached certificate
    /// before it points at the write.
    /// </summary>
    public static string DescribeServed(
        string thumbprint,
        TlsProbeResult probe,
        string placed = "the file just written",
        string failed = "the write failed")
    {
        if (!probe.Succeeded)
        {
            return $"TLS probe did not complete: {probe.Error}. {thumbprint} is written; " +
                   "run Verify TLS (SNI) once the site answers.";
        }

        if (probe.ServedThumbprint.Length == 0)
            return "TLS probe answered but reported no certificate; run Verify TLS (SNI) to read what the server presents.";

        return probe.ServedThumbprint.Equals(thumbprint, StringComparison.OrdinalIgnoreCase)
            ? $"TLS probe: the server presented {probe.ServedThumbprint} ({probe.ServedSubject}), {placed}."
            : $"TLS probe: the server presented {probe.ServedThumbprint} ({probe.ServedSubject}), not {thumbprint}. " +
              $"IIS can keep serving a cached certificate: recycle the site and probe again before concluding {failed}.";
    }

    private (RenewalRun Plan, CcsFilePreview? File, PfxFileCheck? Pfx) Build(
        RenewalRow row, CcsState ccs, IRenewalProvider provider, SecureString? pfxPassword)
    {
        var steps = new List<RenewalRunStep>();
        var host = (row.HostName ?? "").Trim().TrimEnd('.').ToLowerInvariant();

        // The Host column is the binding's DisplayHost, which substitutes "(no host name)".
        if (host.Length == 0 || host.StartsWith('('))
            return (NotReady(provider.Name, steps, "This binding has no host name, so no store file can be named for it."), null, null);

        return row.UsesCcs
            ? BuildCcs(row, ccs, provider, host, steps, pfxPassword)
            : BuildLocal(row, provider, host, steps, pfxPassword);
    }

    private (RenewalRun Plan, CcsFilePreview? File, PfxFileCheck? Pfx) BuildCcs(
        RenewalRow row, CcsState ccs, IRenewalProvider provider, string host, List<RenewalRunStep> steps, SecureString? pfxPassword)
    {
        steps.Add(new RenewalRunStep
        {
            Step = "Binding",
            Detail = $"{row.SiteName} {row.BindingInformation}: the certificate comes from the CCS store by host name, " +
                     "so a renewal replaces one store file and changes no binding.",
            Writes = "no"
        });

        if (!ccs.Enabled)
        {
            return (NotReady(provider.Name, steps,
                "CCS is not confirmed as enabled, so IIS is not serving certificates from the store."), null, null);
        }

        if (ccs.StorePath.Length == 0 || !ccs.StoreReadable)
        {
            return (NotReady(provider.Name, steps,
                "The CCS store folder is not configured or cannot be read, so no store file could be written."), null, null);
        }

        var candidate = provider.Locate(host);
        if (!candidate.Found)
        {
            steps.Add(new RenewalRunStep { Step = "Obtain", Detail = candidate.Detail, Writes = "no" });
            return (NotReady(provider.Name, steps, $"No renewal certificate is ready for {host}: {candidate.Detail}"), null, null);
        }

        steps.Add(new RenewalRunStep
        {
            Step = "Obtain",
            Detail = $"{provider.Name}: {candidate.Detail}",
            Writes = "no"
        });

        // The same check the store write makes, against the store it would write into, so a PFX the
        // operator sees as ready here cannot be refused later for a reason the plan could have shown.
        var file = _files.Inspect(candidate.PfxPath, host, ccs.StorePath, pfxPassword, allowReplace: true);
        if (!file.Ok)
        {
            steps.Add(new RenewalRunStep { Step = "Validate", Detail = file.Error, Writes = "no" });
            return (NotReady(provider.Name, steps, $"The handoff PFX cannot be used for {host}: {file.Error}"), null, null);
        }

        steps.Add(new RenewalRunStep
        {
            Step = "Validate",
            Detail = $"{file.FileName}: {file.Thumbprint} expires {file.Expiry}, covers {host} and has a private key.",
            Writes = "no"
        });

        steps.Add(new RenewalRunStep
        {
            Step = "Backup",
            Detail = file.ReplacesExisting
                ? $"The current {file.FileName} is copied to the backup folder and recorded before any write, " +
                  "so Backups & Rollback can put it back."
                : $"No {file.FileName} is in {file.StorePath} yet, so the backup record notes that the write created it " +
                  "and Backups & Rollback then removes it.",
            Writes = "yes"
        });

        steps.Add(new RenewalRunStep
        {
            Step = "Write",
            Detail = $"Write {file.FileName} to {file.StorePath} through a temporary name, then rename it over the target. " +
                     "The PFX bytes are written unchanged, so a store with a private-key password needs a file protected by it.",
            Writes = "yes"
        });

        steps.Add(new RenewalRunStep
        {
            Step = "Verify",
            Detail = $"Verify TLS (SNI) must present {file.Thumbprint}. If the probe still shows the old certificate, " +
                     "recycle the site and probe again: IIS can keep serving a cached certificate.",
            Writes = "no"
        });

        var plan = new RenewalRun(
            true,
            provider.Name,
            $"Dry run for {host}: {file.FileName} is ready. Committing would record a backup, write the file and then " +
            "need a TLS probe to confirm it is served.",
            "",
            steps);

        return (plan, file, null);
    }

    private (RenewalRun Plan, CcsFilePreview? File, PfxFileCheck? Pfx) BuildLocal(
        RenewalRow row, IRenewalProvider provider, string host, List<RenewalRunStep> steps, SecureString? pfxPassword)
    {
        steps.Add(new RenewalRunStep
        {
            Step = "Binding",
            Detail = $"{row.SiteName} {row.BindingInformation}: the certificate is a LocalMachine certificate assigned to " +
                     "this binding, so a renewal imports the new certificate and assigns it; the SSL flags, address, " +
                     "port and host name are not changed.",
            Writes = "no"
        });

        var candidate = provider.Locate(host);
        if (!candidate.Found)
        {
            steps.Add(new RenewalRunStep { Step = "Obtain", Detail = candidate.Detail, Writes = "no" });
            return (NotReady(provider.Name, steps, $"No renewal certificate is ready for {host}: {candidate.Detail}"), null, null);
        }

        steps.Add(new RenewalRunStep
        {
            Step = "Obtain",
            Detail = $"{provider.Name}: {candidate.Detail}",
            Writes = "no"
        });

        var check = PfxFile.Inspect(candidate.PfxPath, host, pfxPassword);
        if (!check.Ok)
        {
            steps.Add(new RenewalRunStep { Step = "Validate", Detail = check.Error, Writes = "no" });
            return (NotReady(provider.Name, steps, $"The handoff PFX cannot be used for {host}: {check.Error}"), null, null);
        }

        var fileName = Path.GetFileName(candidate.PfxPath);

        steps.Add(new RenewalRunStep
        {
            Step = "Validate",
            Detail = $"{fileName}: {check.Thumbprint} expires {check.Expiry}, covers {host} and has a private key.",
            Writes = "no"
        });

        steps.Add(new RenewalRunStep
        {
            Step = "Backup",
            Detail = "A binding backup records the certificate and HTTP.sys mapping this binding uses now, before the " +
                     "assignment, so Backups & Rollback can restore this one binding.",
            Writes = "yes"
        });

        steps.Add(new RenewalRunStep
        {
            Step = "Import",
            Detail = $"Import {check.Thumbprint} into LocalMachine\\{LocalRenewalService.StoreName} with its private key, " +
                     "not marked exportable. The certificate is not removed again by a rollback.",
            Writes = "yes"
        });

        steps.Add(new RenewalRunStep
        {
            Step = "Assign",
            Detail = $"Assign it to {row.SiteName} {row.BindingInformation} and commit applicationHost.config.",
            Writes = "yes"
        });

        steps.Add(new RenewalRunStep
        {
            Step = "Verify",
            Detail = $"Verify TLS (SNI) must present {check.Thumbprint}. If the probe still shows the old certificate, " +
                     "recycle the site and probe again: IIS can keep serving a cached certificate.",
            Writes = "no"
        });

        var plan = new RenewalRun(
            true,
            provider.Name,
            $"Dry run for {host}: {fileName} is ready. Committing would import it into LocalMachine\\" +
            $"{LocalRenewalService.StoreName}, assign it to the binding behind its backup record and then need a TLS " +
            "probe to confirm it is served.",
            "",
            steps);

        return (plan, null, check);
    }

    private static RenewalRun NotReady(string provider, List<RenewalRunStep> steps, string error) =>
        new(false, provider, "No commit is possible yet.", error, steps);

    private static RenewalCommit Fail(string error) =>
        new(false, new CcsFileResult(false, error, "", null), "", "", "");
}
