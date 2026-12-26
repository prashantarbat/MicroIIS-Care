using System.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

/// <summary>The PFX files in the handoff folder, or why the folder could not be read.</summary>
public sealed record RenewalHandoffInventory(
    string Folder,
    bool FolderExists,
    string Error,
    IReadOnlyList<RenewalHandoffFile> Files);

/// <summary>
/// Reads the folder an external renewal client writes into. The app never creates, writes, renames or
/// deletes anything here, and never holds the client's credentials: it only opens what is already
/// there, with an ephemeral key set, and says whether the certificate can serve its host.
///
/// A file's host comes from its name, the same way IIS resolves a store file: <c>host.pfx</c> or the
/// wildcard <c>_.domain.pfx</c>. A file whose certificate cannot be opened is listed with that reason
/// instead of being hidden, so a password-protected PFX is visible and clearly not usable here.
/// </summary>
public sealed class RenewalHandoffService
{
    /// <summary>Where the operator's client should put the PFX. Created by the client or the operator, never by this app.</summary>
    public static string DefaultFolder => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "MICRON",
        "IIS-SSL-Manager",
        "RenewalHandoff");

    public RenewalHandoffInventory Read(string folder, SecureString? password = null)
    {
        var path = (folder ?? "").Trim();
        if (path.Length == 0)
            return new RenewalHandoffInventory(path, false, "The renewal handoff folder is not configured.", Array.Empty<RenewalHandoffFile>());

        try
        {
            if (!Directory.Exists(path))
            {
                return new RenewalHandoffInventory(
                    path,
                    false,
                    $"The renewal handoff folder does not exist yet ({path}). The renewal client creates it when it writes the first PFX.",
                    Array.Empty<RenewalHandoffFile>());
            }

            var files = Directory
                .GetFiles(path, "*.pfx", SearchOption.TopDirectoryOnly)
                .OrderBy(f => f, StringComparer.OrdinalIgnoreCase)
                .Select(f => ReadFile(f, password))
                .ToList();

            return new RenewalHandoffInventory(path, true, "", files);
        }
        catch (Exception ex)
        {
            return new RenewalHandoffInventory(path, false, $"The renewal handoff folder could not be listed: {ex.Message}", Array.Empty<RenewalHandoffFile>());
        }
    }

    /// <summary>
    /// This app's candidate for a host: the exact name first, then the wildcard file for its parent
    /// domain, and only when no exact-named file exists. IIS matches the exact name and uses the
    /// wildcard when that name is missing; what it does with an exact file it cannot load is not
    /// documented, so an unusable exact file yields no candidate rather than a write planned from
    /// the wildcard's certificate.
    /// </summary>
    public static RenewalHandoffFile? FindForHost(RenewalHandoffInventory inventory, string host)
    {
        var cleanHost = (host ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        if (cleanHost.Length == 0) return null;

        var exactName = CcsService.CcsFileNameForHost(cleanHost);
        var exact = inventory.Files.FirstOrDefault(f => f.FileName.Equals(exactName, StringComparison.OrdinalIgnoreCase));
        if (exact is not null)
            return exact.Usable ? exact : null;

        var wildcard = CcsService.WildcardFileName(cleanHost);
        if (wildcard.Length == 0) return null;

        var wildcardFile = inventory.Files.FirstOrDefault(f => f.FileName.Equals(wildcard, StringComparison.OrdinalIgnoreCase));
        return wildcardFile is { Usable: true } ? wildcardFile : null;
    }

    private static RenewalHandoffFile ReadFile(string path, SecureString? password = null)
    {
        var info = new FileInfo(path);
        var host = HostFromFileName(info.Name);
        var lastWrite = info.LastWriteTime.ToString("yyyy-MM-dd HH:mm");

        X509Certificate2? cert = null;
        var note = "";
        var keyInspected = true;

        try
        {
            cert = X509CertificateLoader.LoadPkcs12FromFile(path, "", X509KeyStorageFlags.EphemeralKeySet);
        }
        catch (CryptographicException) when (password is { Length: > 0 })
        {
            try
            {
                cert = X509CertificateLoader.LoadPkcs12FromFile(path, PfxFile.Reveal(password), X509KeyStorageFlags.EphemeralKeySet);
            }
            catch (CryptographicException)
            {
                keyInspected = false;
                note = "Not opened: wrong password, or it is not a readable PFX";
                TryLoadPublicCert(path, ref cert);
            }
            catch (Exception ex)
            {
                note = $"Unreadable PFX: {ex.Message}";
            }
        }
        catch (CryptographicException)
        {
            // A PFX this app cannot open with an empty password either needs one or is not a PFX;
            // both are refusals, and a store write cannot re-encrypt bytes it cannot read.
            keyInspected = false;
            note = "Not opened: it needs a password, or it is not a readable PFX";
            TryLoadPublicCert(path, ref cert);
        }
        catch (Exception ex)
        {
            note = $"Unreadable PFX: {ex.Message}";
        }

        if (cert is null)
        {
            return new RenewalHandoffFile
            {
                FileName = info.Name,
                HostName = host,
                LastWrite = lastWrite,
                HasPrivateKey = "not inspected",
                Status = note
            };
        }

        try
        {
            var reasons = new List<string>();
            if (note.Length > 0) reasons.Add(note);

            if (host.Length == 0)
                reasons.Add("The file name is not a host name");

            if (cert.NotAfter <= DateTime.Now)
                reasons.Add($"Expired {cert.NotAfter:yyyy-MM-dd}");
            else if (cert.NotBefore > DateTime.Now)
                reasons.Add($"Not valid until {cert.NotBefore:yyyy-MM-dd}");

            if (keyInspected && !cert.HasPrivateKey)
                reasons.Add("No private key");

            if (host.Length > 0 && !Covers(cert, host))
                reasons.Add($"Does not cover {host}");

            return new RenewalHandoffFile
            {
                FileName = info.Name,
                HostName = host,
                Subject = cert.Subject,
                Thumbprint = cert.Thumbprint ?? "",
                Expires = cert.NotAfter.ToString("yyyy-MM-dd"),
                HasPrivateKey = !keyInspected ? "not inspected" : cert.HasPrivateKey ? "Yes" : "No",
                LastWrite = lastWrite,
                Status = string.Join("; ", reasons),
                FilePath = path,
                Usable = reasons.Count == 0
            };
        }
        finally
        {
            cert.Dispose();
        }
    }

    private static void TryLoadPublicCert(string path, ref X509Certificate2? cert)
    {
        try
        {
            cert = X509CertificateLoader.LoadCertificateFromFile(path);
        }
        catch (Exception)
        {
            // The note already says why no facts are shown.
        }
    }

    /// <summary>A wildcard file is named for a wildcard certificate, so the wildcard itself is what must be covered.</summary>
    private static bool Covers(X509Certificate2 cert, string host) =>
        host.StartsWith("*.", StringComparison.Ordinal)
            ? CertificateService.GetDnsNames(cert).Any(n =>
                n.Trim().TrimEnd('.').Equals(host, StringComparison.OrdinalIgnoreCase))
            : CertificateService.CoversHost(cert, host);

    private static string HostFromFileName(string fileName)
    {
        var name = Path.GetFileNameWithoutExtension(fileName).Trim().ToLowerInvariant();
        return name.Length == 0 ? "" : name.StartsWith("_.", StringComparison.Ordinal) ? "*." + name[2..] : name;
    }

    public static string DefaultVaultPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "MICRON",
        "IIS-SSL-Manager",
        "handoff-pfx-vault.dat");

    public static (bool Ok, string Error) SaveHandoffPassword(SecureString password, string? vaultPath = null)
    {
        try
        {
            var plain = PfxFile.Reveal(password);
            if (string.IsNullOrEmpty(plain))
                return (false, "Enter a non-empty PFX password to save in the encrypted vault.");

            var encrypted = ProtectedData.Protect(Encoding.UTF8.GetBytes(plain), null, DataProtectionScope.LocalMachine);
            var target = vaultPath ?? DefaultVaultPath;
            var dir = Path.GetDirectoryName(target);
            if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);
            File.WriteAllBytes(target, encrypted);
            return (true, "");
        }
        catch (Exception ex)
        {
            return (false, $"Could not protect handoff password: {ex.Message}");
        }
    }

    public static SecureString? LoadHandoffPassword(string? vaultPath = null)
    {
        var target = vaultPath ?? DefaultVaultPath;
        if (!File.Exists(target)) return null;
        try
        {
            var encrypted = File.ReadAllBytes(target);
            var plain = Encoding.UTF8.GetString(ProtectedData.Unprotect(encrypted, null, DataProtectionScope.LocalMachine));
            if (plain.Length == 0) return null;
            var sec = new SecureString();
            foreach (var ch in plain) sec.AppendChar(ch);
            sec.MakeReadOnly();
            return sec;
        }
        catch
        {
            return null;
        }
    }

    public static void ClearHandoffPassword(string? vaultPath = null)
    {
        var target = vaultPath ?? DefaultVaultPath;
        if (File.Exists(target)) File.Delete(target);
    }

    public static (int Applied, int Failed, IReadOnlyList<string> Messages) ApplyDueHandoffRenewals(
        string handoffFolder,
        CcsState ccs,
        IReadOnlyList<BindingRecord> bindings,
        IReadOnlyList<RenewalRow> renewals,
        BackupService backup,
        Action<string>? log = null,
        string? vaultPath = null)
    {
        var handoff = new RenewalHandoffService();
        using var savedPwd = LoadHandoffPassword(vaultPath);
        var provider = new HandoffFolderProvider(handoff, handoffFolder, savedPwd);
        var runner = new RenewalRunService(backupService: backup);

        var applied = 0;
        var failed = 0;
        var messages = new List<string>();

        foreach (var row in renewals.Where(r => r.Due == "Yes"))
        {
            var plan = runner.Preview(row, ccs, provider, savedPwd);
            if (!plan.Ready)
                continue;

            log?.Invoke($"Installing handoff PFX for {row.SiteName} ({row.HostName})…");
            if (row.UsesCcs)
            {
                var commit = runner.Commit(row, ccs, provider, savedPwd);
                if (commit.Ok)
                {
                    applied++;
                    var m = $"Applied CCS handoff renewal for '{row.SiteName}' ({commit.FileName} -> {commit.Thumbprint}).";
                    messages.Add(m);
                    ChangeJournalService.Record("Handoff auto-renewal (CCS)", row.SiteName, m, "Automated --renew-handoff succeeded.", true);
                }
                else
                {
                    failed++;
                    var err = $"FAILED handoff renewal for '{row.SiteName}': {commit.Result.Error}";
                    messages.Add(err);
                    ChangeJournalService.Record("Handoff auto-renewal (CCS)", row.SiteName, commit.Result.Error, "Automated --renew-handoff failed.", false);
                }
            }
            else
            {
                var binding = bindings.FirstOrDefault(b =>
                    string.Equals(b.SiteName, row.SiteName, StringComparison.OrdinalIgnoreCase) &&
                    string.Equals(b.BindingInformation, row.BindingInformation, StringComparison.OrdinalIgnoreCase));
                if (binding is null) continue;

                var localRes = runner.CommitLocal(row, ccs, provider, binding, savedPwd);
                if (localRes.Ok)
                {
                    applied++;
                    var m = $"Applied handoff renewal for '{row.SiteName}' ({localRes.Thumbprint}).";
                    messages.Add(m);
                    ChangeJournalService.Record("Handoff auto-renewal", row.SiteName, m, "Automated --renew-handoff succeeded.", true);
                }
                else
                {
                    failed++;
                    var err = $"FAILED handoff renewal for '{row.SiteName}': {localRes.Error}";
                    messages.Add(err);
                    ChangeJournalService.Record("Handoff auto-renewal", row.SiteName, localRes.Error, "Automated --renew-handoff failed.", false);
                }
            }
        }

        return (applied, failed, messages);
    }
}
