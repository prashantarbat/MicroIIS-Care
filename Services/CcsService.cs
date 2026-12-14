using MicronIISSSLManager.Models;
using Microsoft.Win32;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace MicronIISSSLManager.Services;

/// <summary>
/// Read-only view of the IIS Central Certificate Store (CCS): whether the feature is installed,
/// whether the store is enabled, which folder it uses, which PFX files are in it, and which file each
/// CCS binding resolves to.
///
/// Enablement is confirmed through <see cref="CcsCommandProbe"/>; the CCS registry key is read only
/// as a hint because its value names are not a documented contract. When IIS does not answer, the
/// state is reported as unconfirmed instead of being asserted from the registry.
///
/// Nothing here writes to IIS, the registry, or a certificate store. Store files are opened with an
/// ephemeral key set so inspection cannot create a key container on the machine.
/// </summary>
public sealed class CcsService
{
    private const string RegistryPath = @"SOFTWARE\Microsoft\IIS\CentralCertProvider";

    private CcsState? _cached;
    private string _cachedSignature = "";

    /// <summary>Clears the cached provider answer, so the next read asks IIS again.</summary>
    public void Invalidate()
    {
        _cached = null;
        _cachedSignature = "";
    }

    public CcsState ReadState()
    {
        var configPath = Path.Combine(Environment.SystemDirectory, "inetsrv", "config");

        if (!Directory.Exists(configPath))
            return new CcsState
            {
                Availability = CcsAvailability.IisUnavailable,
                Source = "no IIS configuration",
                Detail = $"IIS configuration not found ({configPath}); CCS state cannot be read on this machine."
            };

        var hints = ReadRegistryHints();
        var signature = BuildSignature(hints);

        // Refresh stays fast: IIS is asked again only when the registry hints moved or an explicit
        // action cleared the cache. A cached answer says that it is cached.
        if (_cached is not null && _cachedSignature == signature)
            return WithFreshStoreAccess(_cached);

        var probe = CcsCommandProbe.Query();
        var warnings = new List<string>();

        if (probe.Ok && TryReadEnabled(probe.Values, out var enabled))
        {
            var storePath = FirstNonEmpty(
                ProbeValue(probe.Values, "CertStoreLocation", "CertificateStoreName", "StoreName", "Path", "PhysicalPath"),
                hints.StorePath);

            var identity = FirstNonEmpty(
                ProbeValue(probe.Values, "UserName", "Username", "Identity"),
                hints.IdentityName);

            var hasSharePassword = ProbeHasValue(probe.Values, "Password") || hints.HasSharePassword;
            var hasKeyPassword = ProbeHasValue(probe.Values, "PrivateKeyPassword") || hints.HasPrivateKeyPassword;

            string detail;
            if (enabled)
            {
                detail = storePath.Length > 0
                    ? $"CCS enabled: IIS reads certificates from {storePath}."
                    : "CCS reports enabled but no store path is configured, so no certificate can be resolved.";

                if (storePath.Length == 0)
                    warnings.Add("CCS is enabled without a store path.");
            }
            else
            {
                detail = "CCS is installed but disabled. CCS bindings cannot be served in this state: IIS only " +
                         "loads certificates from the store once it is enabled.";
                if (storePath.Length > 0)
                    detail += $" Configured store path: {storePath}.";
            }

            if (identity.Length > 0)
                detail += $" Share identity: {identity}.";
            if (hasSharePassword)
                detail += " A share password is configured (value not read).";
            if (hasKeyPassword)
                detail += " A private-key password is configured (value not read).";

            var readable = IsStoreReadable(storePath, warnings);

            var confirmedState = new CcsState
            {
                Availability = enabled ? CcsAvailability.Enabled : CcsAvailability.Disabled,
                Source = "Get-IISCentralCertProvider",
                StorePath = storePath,
                IdentityName = identity,
                HasSharePassword = hasSharePassword,
                HasPrivateKeyPassword = hasKeyPassword,
                StoreReadable = readable,
                Detail = detail,
                Warnings = warnings
            };

            Remember(confirmedState, signature);
            return confirmedState;
        }

        // IIS could not be asked (servers without the IISAdministration cmdlets land here).
        var state = FallbackState(hints, probe, warnings);
        Remember(state, signature);
        return state;
    }

    // Store-access warnings are recomputed on every read, so they are identifiable and never kept
    // from a previous read.
    private const string StoreUnreachable = "The store path cannot be reached from this account:";
    private const string StoreUnlistable = "The store folder exists but cannot be listed:";
    private const string StoreCheckFailed = "The store path could not be checked:";

    /// <summary>
    /// Returns a cached provider answer with the store's reachability recomputed. The enabled state,
    /// path and identity are provider facts that stay valid until the hints move, but whether this
    /// account can reach and list the folder is local and can change at any time: a share going away
    /// or a permission change must make the bindings say the folder cannot be listed, not that every
    /// certificate file is missing.
    /// </summary>
    internal static CcsState WithFreshStoreAccess(CcsState state)
    {
        var accessWarnings = new List<string>();
        var readable = IsStoreReadable(state.StorePath, accessWarnings);

        var kept = state.Warnings
            .Where(w => !w.StartsWith(StoreUnreachable, StringComparison.Ordinal) &&
                        !w.StartsWith(StoreUnlistable, StringComparison.Ordinal) &&
                        !w.StartsWith(StoreCheckFailed, StringComparison.Ordinal));

        return state with
        {
            FromCache = true,
            StoreReadable = readable,
            Warnings = kept.Concat(accessWarnings).ToList()
        };
    }

    /// <summary>
    /// The state shown when IIS cannot answer: registry values as a clearly labelled, unverified
    /// fallback, or "no registry data" when even those are absent. Nothing here is asserted.
    /// </summary>
    private static CcsState FallbackState(RegistryHints hints, CcsProbeResult probe, List<string> warnings)
    {
        var why = probe.Ok
            ? "Get-IISCentralCertProvider returned no usable Enabled value"
            : $"Get-IISCentralCertProvider could not be queried: {probe.Error}";

        var readable = IsStoreReadable(hints.StorePath, warnings);

        if (hints.KeyExists)
        {
            var facts = new List<string>
            {
                hints.Enabled switch
                {
                    true => "enabled",
                    false => "disabled",
                    _ => "enabled state not recorded"
                }
            };

            if (hints.StorePath.Length > 0) facts.Add($"store {hints.StorePath}");
            if (hints.IdentityName.Length > 0) facts.Add($"identity {hints.IdentityName}");
            if (hints.HasPrivateKeyPassword) facts.Add("private-key password configured");
            if (hints.HasSharePassword) facts.Add("share password configured");

            return new CcsState
            {
                Availability = CcsAvailability.Unverified,
                Source = "registry values (unverified)",
                StorePath = hints.StorePath,
                IdentityName = hints.IdentityName,
                HasSharePassword = hints.HasSharePassword,
                HasPrivateKeyPassword = hints.HasPrivateKeyPassword,
                StoreReadable = readable,
                Detail = $"CCS state is unverified ({why}). Registry values say: {string.Join("; ", facts)}. " +
                         "These are registry values only and are not a confirmation.",
                Warnings = warnings
            };
        }

        return new CcsState
        {
            Availability = CcsAvailability.Unconfirmed,
            Source = "no registry data",
            StorePath = hints.StorePath,
            IdentityName = hints.IdentityName,
            HasSharePassword = hints.HasSharePassword,
            HasPrivateKeyPassword = hints.HasPrivateKeyPassword,
            StoreReadable = readable,
            Detail = $"CCS state could not be confirmed. {why}. No CCS registry key was found either, " +
                     "which on its own does not prove the feature is absent.",
            Warnings = warnings
        };
    }

    /// <summary>Reads the PFX files in the store. Listing failures are returned separately from an empty folder.</summary>
    public IReadOnlyList<CcsCertificateFile> ReadStoreFiles(string storePath) => ReadStoreFiles(storePath, out _);

    public IReadOnlyList<CcsCertificateFile> ReadStoreFiles(string storePath, out string error)
    {
        error = "";
        var files = new List<CcsCertificateFile>();
        if (string.IsNullOrWhiteSpace(storePath))
        {
            error = "The CCS store folder is not configured.";
            return files;
        }

        string[] paths;
        try
        {
            paths = Directory.GetFiles(storePath, "*", SearchOption.TopDirectoryOnly);
        }
        catch (Exception ex)
        {
            error = $"The CCS store folder could not be listed ({storePath}): {ex.Message}";
            return files;
        }

        foreach (var path in paths
                     .Where(p => p.EndsWith(".pfx", StringComparison.OrdinalIgnoreCase))
                     .OrderBy(p => p, StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                files.Add(ReadFile(path));
            }
            catch (Exception ex)
            {
                // A file can vanish or become unreadable between listing and reading. Report that
                // one file instead of failing the whole inventory.
                files.Add(new CcsCertificateFile
                {
                    FileName = Path.GetFileName(path),
                    Status = $"Unreadable: {ex.Message}"
                });
            }
        }

        return files;
    }

    /// <summary>
    /// Matches every CCS binding to the file IIS would load: the exact host name first, then the
    /// wildcard file for its parent domain. Bindings that cannot use CCS, and a store whose state is
    /// disabled or unconfirmed, are reported as such instead of being silently left blank.
    /// </summary>
    public IReadOnlyList<CcsBindingResolution> ResolveBindings(
        IEnumerable<BindingRecord> bindings,
        IReadOnlyList<CcsCertificateFile> files,
        CcsState state)
    {
        var byName = files
            .GroupBy(f => f.FileName, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        var rows = new List<CcsBindingResolution>();

        foreach (var binding in bindings)
        {
            // sslFlags bit 2 is the central certificate store flag. Every other binding is served
            // from the certificate store and is already covered by the other tabs.
            if ((binding.SslFlags & 2) == 0) continue;

            var host = (binding.HostName ?? "").Trim().TrimEnd('.').ToLowerInvariant();
            var expected = CcsFileNameForHost(host);
            var wildcard = WildcardFileName(host);

            var resolved = "";
            var ok = false;
            string status;

            if (host.Length == 0)
            {
                status = "CCS binding without a host name: IIS cannot resolve a store file";
            }
            else if (state.Availability == CcsAvailability.IisUnavailable)
            {
                status = "IIS unavailable here: CCS state cannot be read";
            }
            else if (state.Availability == CcsAvailability.Disabled)
            {
                status = "CCS disabled: this binding cannot be served until the store is enabled";
            }
            else if (state.Availability == CcsAvailability.Unconfirmed)
            {
                status = $"CCS state unconfirmed: IIS may or may not serve {expected}";
            }
            else if (state.Availability == CcsAvailability.Unverified)
            {
                status = $"CCS unverified: cannot confirm whether IIS serves {expected}";
            }
            else if (!state.StoreReadable)
            {
                // An unreadable folder is not an empty folder: do not report the file as missing.
                status = $"Store folder not readable: cannot say whether {expected} exists";
            }
            else if (byName.TryGetValue(expected, out var exact))
            {
                resolved = expected;
                status = DescribeResolution(exact, host, mode: "");
                ok = status == "Resolved";
            }
            else if (wildcard.Length > 0 && byName.TryGetValue(wildcard, out var wild))
            {
                resolved = wildcard;
                status = DescribeResolution(wild, host, "wildcard");
                ok = status == "Resolved via wildcard";
            }
            else
            {
                status = wildcard.Length > 0
                    ? $"No file: {expected} is missing, and no {wildcard}"
                    : $"No file: {expected} is missing";
            }

            rows.Add(new CcsBindingResolution
            {
                SiteName = binding.SiteName,
                BindingInformation = binding.BindingInformation,
                HostName = host.Length == 0 ? "(no host name)" : host,
                ExpectedFile = expected,
                ResolvedFile = resolved,
                Status = status,
                Ok = ok
            });
        }

        return rows;
    }

    /// <summary>Filename IIS looks for, from a binding host name or a certificate DNS name.</summary>
    public static string CcsFileNameForHost(string host)
    {
        host = (host ?? "").Trim().TrimEnd('.');
        if (host.Length == 0) return "";

        var wildcard = host.StartsWith("*.", StringComparison.Ordinal);
        if (wildcard) host = host[2..];

        try
        {
            host = new IdnMapping().GetAscii(host);
        }
        catch (ArgumentException)
        {
            // Not an IDN-eligible name (for example a single label with an underscore).
        }

        host = host.ToLowerInvariant();
        return (wildcard ? "_." : "") + host + ".pfx";
    }

    /// <summary>Wildcard file IIS falls back to for a host name, or empty when there is no parent domain.</summary>
    public static string WildcardFileName(string host)
    {
        host = (host ?? "").Trim().TrimEnd('.');
        var dot = host.IndexOf('.');
        if (dot <= 0 || dot == host.Length - 1) return "";

        var parent = host[(dot + 1)..];
        return CcsFileNameForHost("*." + parent);
    }

    public static string Describe(
        CcsState state,
        IReadOnlyList<CcsCertificateFile> files,
        IReadOnlyList<CcsBindingResolution> rows)
    {
        var text = state.Detail;

        if (state.Source.Length > 0)
            text += $" State source: {state.Source}.";

        if (state.FromCache)
            text += " (cached; use Re-read CCS state to probe IIS again.)";

        if (state.StoreReadable)
            text += $" {files.Count} PFX file(s) in the store.";

        if (rows.Count > 0)
            text += $" CCS bindings: {rows.Count}; resolved to a store file: {rows.Count(r => r.Ok)}.";
        else if (files.Count > 0)
        {
            text += " No IIS binding uses the central certificate store yet.";
        }

        if (state.Warnings.Count > 0)
        {
            text += " " + string.Join(" ", state.Warnings.Take(3));
            if (state.Warnings.Count > 3)
                text += $" (+{state.Warnings.Count - 3} more)";
        }

        return text;
    }

    private static CcsCertificateFile ReadFile(string path)
    {
        var info = new FileInfo(path);
        var lastWrite = info.LastWriteTime.ToString("yyyy-MM-dd HH:mm");

        X509Certificate2? cert = null;
        var note = "";
        var keyInspected = true;

        try
        {
            // EphemeralKeySet keeps the private key in memory only: inspecting the store can never
            // create or alter a machine key container.
            cert = X509CertificateLoader.LoadPkcs12FromFile(path, "", X509KeyStorageFlags.EphemeralKeySet);
        }
        catch (CryptographicException)
        {
            keyInspected = false;
            try
            {
                cert = X509CertificateLoader.LoadCertificateFromFile(path);
                note = "Password-protected PFX: contents not inspected";
            }
            catch (Exception ex)
            {
                // The only other reason a CCS PFX cannot be opened is that it needs the store's
                // private-key password, which this tool deliberately does not hold.
                note = $"Unreadable without the private-key password (or corrupt): {ex.Message}";
            }
        }
        catch (Exception ex)
        {
            note = $"Unreadable: {ex.Message}";
        }

        if (cert is null)
            return new CcsCertificateFile { FileName = info.Name, LastWrite = lastWrite, Status = note };

        try
        {
            var names = CertificateService.GetDnsNames(cert).ToList();
            if (names.Count == 0 && cert.GetNameInfo(X509NameType.DnsName, false) is { Length: > 0 } cn)
                names.Add(cn);

            names = names
                .Select(n => n.Trim().TrimEnd('.').ToLowerInvariant())
                .Where(n => n.Length > 0)
                .Distinct(StringComparer.Ordinal)
                .ToList();

            var expected = names.Select(CcsFileNameForHost).Where(n => n.Length > 0).ToList();

            var naming = expected.Count == 0
                ? "Certificate has no DNS name"
                : expected.Contains(info.Name, StringComparer.OrdinalIgnoreCase)
                    ? "Matches a name in the certificate"
                    : $"Does not match: expected {string.Join(" or ", expected)}";

            var status = note;
            if (cert.NotAfter < DateTime.Now)
                status = status.Length > 0 ? $"{status}; expired" : "Expired";
            if (keyInspected && !cert.HasPrivateKey)
                status = status.Length > 0 ? $"{status}; no private key" : "No private key";

            return new CcsCertificateFile
            {
                FileName = info.Name,
                Naming = naming,
                Subject = cert.Subject,
                DnsNames = names.Count > 0 ? string.Join(", ", names) : "(none)",
                Thumbprint = cert.Thumbprint ?? "",
                Expires = cert.NotAfter.ToString("yyyy-MM-dd"),
                HasPrivateKey = !keyInspected ? "not inspected" : cert.HasPrivateKey ? "Yes" : "No",
                LastWrite = lastWrite,
                Status = status,
                Names = names
            };
        }
        finally
        {
            cert.Dispose();
        }
    }

    private static string DescribeResolution(CcsCertificateFile file, string host, string mode)
    {
        var prefix = mode.Length > 0 ? $"Resolved via {mode}" : "Resolved";

        var problems = new List<string>();
        if (file.Status.Length > 0)
            problems.Add(file.Status.ToLowerInvariant());
        if (file.HasNames && !file.Names.Any(n => CertificateService.HostMatches(n, host)))
            problems.Add("certificate does not cover this host name");

        return problems.Count == 0 ? prefix : $"{prefix}: {string.Join("; ", problems)}";
    }

    private void Remember(CcsState state, string signature)
    {
        _cached = state;
        _cachedSignature = signature;
    }

    /// <summary>Registry hints that, when they change, may mean the provider state changed.</summary>
    private static string BuildSignature(RegistryHints hints) =>
        $"{hints.KeyExists}|{string.Join(",", hints.ValueNames.OrderBy(n => n, StringComparer.OrdinalIgnoreCase))}|" +
        $"{hints.StorePath}|{hints.IdentityName}|{hints.HasSharePassword}|{hints.HasPrivateKeyPassword}|{hints.Enabled}";

    private sealed record RegistryHints(
        bool KeyExists,
        IReadOnlyList<string> ValueNames,
        string StorePath,
        string IdentityName,
        bool HasSharePassword,
        bool HasPrivateKeyPassword,
        bool? Enabled);

    /// <summary>
    /// Reads the CCS registry key as a hint only. No enablement is inferred from it, and the password
    /// values are never read: only their names are observed.
    /// </summary>
    private static RegistryHints ReadRegistryHints()
    {
        var none = new RegistryHints(false, Array.Empty<string>(), "", "", false, false, null);

        try
        {
            // The 64-bit view is deliberate: a 32-bit build would be redirected to WOW6432Node and
            // would never see the key IIS uses.
            using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var key = baseKey.OpenSubKey(RegistryPath, writable: false);
            if (key is null) return none;

            var names = key.GetValueNames();
            var enabledValue = key.GetValue("Enabled");

            return new RegistryHints(
                true,
                names,
                ReadText(key, "CertificateStoreName", "StoreName", "PhysicalPath"),
                ReadText(key, "UserName", "Username", "Identity"),
                HasName(names, "Password"),
                HasName(names, "PrivateKeyPassword"),
                enabledValue switch
                {
                    int number => number != 0,
                    string text when bool.TryParse(text, out var parsed) => parsed,
                    _ => null
                });
        }
        catch (Exception)
        {
            // A hint must never break discovery, whatever the registry does.
            return none;
        }
    }

    private static bool IsStoreReadable(string path, List<string> warnings)
    {
        if (path.Length == 0) return false;

        bool exists;
        try
        {
            exists = Directory.Exists(path);
        }
        catch (Exception ex)
        {
            warnings.Add($"{StoreCheckFailed} {ex.Message}");
            return false;
        }

        if (!exists)
        {
            warnings.Add($"{StoreUnreachable} {path}");
            return false;
        }

        if (TryList(path, out var error)) return true;

        warnings.Add($"{StoreUnlistable} {error}");
        return false;
    }

    private static bool TryList(string path, out string error)
    {
        try
        {
            using var enumerator = Directory
                .EnumerateFiles(path, "*", SearchOption.TopDirectoryOnly)
                .GetEnumerator();
            enumerator.MoveNext();
            error = "";
            return true;
        }
        catch (Exception ex)
        {
            error = ex.Message;
            return false;
        }
    }

    private static bool TryReadEnabled(IReadOnlyDictionary<string, string> values, out bool enabled)
    {
        enabled = false;
        return bool.TryParse(ProbeValue(values, "Enabled"), out enabled);
    }

    private static string ProbeValue(IReadOnlyDictionary<string, string> values, params string[] names)
    {
        foreach (var name in names)
        {
            if (values.TryGetValue(name, out var value) && !string.IsNullOrWhiteSpace(value))
                return value.Trim();
        }

        return "";
    }

    private static bool ProbeHasValue(IReadOnlyDictionary<string, string> values, string name) =>
        values.TryGetValue(name, out var value) && !string.IsNullOrWhiteSpace(value);

    private static string FirstNonEmpty(string first, string second) =>
        first.Length > 0 ? first : second;

    private static string ReadText(RegistryKey key, params string[] names)
    {
        foreach (var name in names)
        {
            if (key.GetValue(name) is string value && value.Trim().Length > 0)
                return value.Trim();
        }

        return "";
    }

    private static bool HasName(IReadOnlyList<string> names, string name) =>
        names.Any(n => n.Equals(name, StringComparison.OrdinalIgnoreCase));
}
