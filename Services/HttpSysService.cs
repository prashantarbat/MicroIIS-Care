using System.Diagnostics;
using System.Net;
using System.Text.Json;
using Microsoft.Win32;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

/// <summary>
/// Reads the SSL certificate mappings registered with HTTP.sys, which is the component
/// that actually terminates TLS. IIS bindings are only the intended configuration; these
/// mappings are what the server serves.
/// </summary>
public sealed class HttpSysService
{
    private const int NetshTimeoutMilliseconds = 30000;

    public HttpSysSslDiscovery GetSslMappings()
    {
        var warnings = new List<string>();
        string? jsonError = null;

        if (HttpSysNativeClient.TryReadAll(out var nativeMappings, out var nativeError))
        {
            var centralStorePorts = ReadCentralStorePorts(warnings);
            return new HttpSysSslDiscovery
            {
                Mappings = IncludeRegistryCentralStoreEntries(nativeMappings, centralStorePorts),
                Source = "Windows HTTP.sys native API (httpapi.dll)",
                Warnings = warnings
            };
        }

        if (!string.IsNullOrWhiteSpace(nativeError))
            warnings.Add($"Native HTTP.sys API fallback: {nativeError}");

        // Windows 11 / Server 2025 and later can emit structured JSON, which avoids
        // depending on the localized netsh text table.
        try
        {
            var json = RunNetsh("http show sslcert json=enable");
            if (json.TrimStart().StartsWith('{'))
            {
                return new HttpSysSslDiscovery
                {
                    Mappings = ParseJson(json, warnings),
                    Source = "netsh http show sslcert json=enable",
                    Warnings = warnings
                };
            }
        }
        catch (Exception ex)
        {
            jsonError = ex.Message;
        }

        try
        {
            var text = RunNetsh("http show sslcert");
            var centralStorePorts = ReadCentralStorePorts(warnings);

            return new HttpSysSslDiscovery
            {
                Mappings = IncludeRegistryCentralStoreEntries(
                    ParseText(text, warnings, centralStorePorts),
                    centralStorePorts),
                Source = "netsh http show sslcert",
                Warnings = warnings
            };
        }
        catch (Exception ex)
        {
            return new HttpSysSslDiscovery
            {
                Source = "netsh http show sslcert",
                Error = jsonError is null
                    ? ex.Message
                    : $"{ex.Message} (structured output unavailable: {jsonError})"
            };
        }
    }

    /// <summary>
    /// Parses the JSON form: one object per binding with <c>IpPort</c>, <c>ConfigType</c>,
    /// <c>SslHash</c> (base64), <c>SslCertStoreName</c>, and <c>GuidString</c>.
    /// </summary>
    public static IReadOnlyList<HttpSysSslMapping> ParseJson(string json, ICollection<string> warnings)
    {
        var mappings = new List<HttpSysSslMapping>();

        using var document = JsonDocument.Parse(json);

        if (!document.RootElement.TryGetProperty("SslCertificateBindings", out var entries) ||
            entries.ValueKind != JsonValueKind.Array)
        {
            warnings.Add("The HTTP.sys JSON output did not contain SslCertificateBindings.");
            return mappings;
        }

        foreach (var entry in entries.EnumerateArray())
        {
            var endpoint = ReadString(entry, "IpPort");
            if (string.IsNullOrWhiteSpace(endpoint))
            {
                warnings.Add("Skipped an HTTP.sys binding that reported no endpoint.");
                continue;
            }

            var configType = entry.TryGetProperty("ConfigType", out var typeElement) &&
                             typeElement.TryGetInt32(out var parsedType)
                ? parsedType
                : 1;

            var mapping = BuildMapping(
                endpoint,
                configType,
                DecodeHash(ReadString(entry, "SslHash")),
                ReadString(entry, "SslCertStoreName") ?? "",
                ReadString(entry, "GuidString") ?? "");

            if (mapping is null)
            {
                warnings.Add($"Could not classify the HTTP.sys endpoint '{endpoint}'.");
                continue;
            }

            mappings.Add(mapping);
        }

        return Sort(mappings);
    }

    /// <summary>
    /// Parses the text table. Entries are split at block boundaries and classified by the shape
    /// of their endpoint value, so <c>ip:port</c> and <c>hostname:port</c> entries never consult a
    /// field label and therefore survive a localized netsh build.
    ///
    /// A central certificate store entry is the one case with no host or address in its key: its
    /// endpoint is a bare port, which looks like an ordinary numeric field. Those entries are
    /// recognized structurally — first field of its own block plus the certificate fields every
    /// binding carries — and confirmed against the ports HTTP.sys registers in
    /// <c>SslCcsBindingInfo</c>. A bare-port block that matches neither pattern is reported as a
    /// warning rather than merged into the entry above it.
    /// </summary>
    public static IReadOnlyList<HttpSysSslMapping> ParseText(
        string text,
        ICollection<string> warnings,
        IReadOnlySet<int>? centralStorePorts = null)
    {
        var ports = centralStorePorts ?? new HashSet<int>();
        var mappings = new List<HttpSysSslMapping>();

        foreach (var block in SplitBlocks(text, ports))
            AddTextBlock(block, ports, mappings, warnings);

        return Sort(mappings);
    }

    /// <summary>
    /// Splits the text into field blocks. A line that is not a field (blank line, column heading,
    /// "Extended Property" heading) ends the current block. An endpoint-shaped value also starts
    /// a new entry, so a netsh build without blank separators cannot merge two bindings.
    /// </summary>
    private static List<List<(string Label, string Value)>> SplitBlocks(
        string text,
        IReadOnlySet<int> centralStorePorts)
    {
        var blocks = new List<List<(string Label, string Value)>>();
        var current = new List<(string Label, string Value)>();

        foreach (var rawLine in text.Split('\n'))
        {
            if (!TrySplitField(rawLine, out var label, out var value))
            {
                Flush();
                continue;
            }

            if (current.Count > 0 && StartsNewEntry(value, centralStorePorts))
                Flush();

            current.Add((label, value));
        }

        Flush();
        return blocks;

        void Flush()
        {
            if (current.Count == 0)
                return;

            blocks.Add(current);
            current = new List<(string Label, string Value)>();
        }
    }

    private static bool StartsNewEntry(string value, IReadOnlySet<int> centralStorePorts)
    {
        if (TryReadEndpoint(value, out _, out _))
            return true;

        // A port-only line is only a new entry when HTTP.sys says that port is a CCS binding;
        // otherwise it is an ordinary numeric field such as a revision or timeout value.
        return int.TryParse(value.Trim(), out var port) && centralStorePorts.Contains(port);
    }

    private static void AddTextBlock(
        List<(string Label, string Value)> block,
        IReadOnlySet<int> centralStorePorts,
        List<HttpSysSslMapping> mappings,
        ICollection<string> warnings)
    {
        if (block.Count == 0)
            return;

        var endpoint = block[0].Value;
        var hash = block.Skip(1).Select(f => f.Value).FirstOrDefault(IsHexThumbprint) ?? "";
        var applicationId = block.Skip(1).Select(f => f.Value).FirstOrDefault(IsApplicationId) ?? "";

        // Port-only block: a central certificate store entry, e.g. "ccs=443".
        if (int.TryParse(endpoint.Trim(), out var barePort) && barePort is > 0 and <= 65535)
        {
            if (centralStorePorts.Contains(barePort) || HasCertificateFields(block))
            {
                mappings.Add(new HttpSysSslMapping
                {
                    Key = HttpSysSslMapping.CcsKey(barePort),
                    Kind = HttpSysMappingKind.CentralCertificateStore,
                    Port = barePort,
                    CertificateThumbprint = hash.ToLowerInvariant(),
                    StoreName = ReadStoreName(block, applicationId),
                    ApplicationId = applicationId
                });
                return;
            }

            // Nothing identifies this block as a binding. Report it instead of merging its
            // fields into the previous mapping, which used to hide CCS bindings entirely.
            if (barePort >= 1024)
                warnings.Add(
                    $"An HTTP.sys block beginning with port {barePort} could not be confirmed as a central " +
                    $"certificate store binding and was ignored. Check the binding with `netsh http show sslcert ccs={barePort}`.");

            return;
        }

        if (!TryReadEndpoint(endpoint, out var hostPart, out _))
        {
            if (HasCertificateFields(block))
                warnings.Add("An HTTP.sys block carrying certificate data had no recognizable endpoint and was ignored.");

            return;
        }

        var configType = LooksLikeIpAddress(hostPart) || hostPart is "*" or "+" ? 1 : 2;
        var store = ReadStoreName(block, applicationId);

        var mapping = BuildMapping(endpoint, configType, hash.ToLowerInvariant(), store, applicationId);
        if (mapping is null)
        {
            warnings.Add($"Could not classify the HTTP.sys endpoint '{endpoint}'.");
            return;
        }

        if (!mapping.UsesCentralStore && mapping.CertificateThumbprint.Length == 0)
            warnings.Add(
                $"HTTP.sys mapping '{mapping.Key}' has no certificate hash; it may be a central certificate store binding.");

        mappings.Add(mapping);
    }

    /// <summary>
    /// Every binding block carries a certificate hash, an application ID, or the "(null)" hash of
    /// a CCS entry. Per-binding extended property blocks carry only numeric settings.
    /// </summary>
    private static bool HasCertificateFields(IEnumerable<(string Label, string Value)> block) =>
        block.Any(f => IsHexThumbprint(f.Value) || IsApplicationId(f.Value));

    /// <summary>
    /// Reads the ports HTTP.sys has registered as central certificate store bindings. This is the
    /// label-independent way to recognize CCS entries in localized netsh output.
    /// </summary>
    private static IReadOnlySet<int> ReadCentralStorePorts(ICollection<string> warnings)
    {
        var ports = new HashSet<int>();

        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var key = baseKey.OpenSubKey(
                @"SYSTEM\CurrentControlSet\Services\HTTP\Parameters\SslCcsBindingInfo");

            if (key is null)
                return ports;

            foreach (var name in key.GetValueNames())
            {
                if (int.TryParse(name, out var port) && port is > 0 and <= 65535)
                    ports.Add(port);
            }

            foreach (var subKeyName in key.GetSubKeyNames())
            {
                if (int.TryParse(subKeyName, out var port) && port is > 0 and <= 65535)
                    ports.Add(port);
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException
                                      or IOException or PlatformNotSupportedException)
        {
            warnings.Add(
                $"Could not read the HTTP.sys SslCcsBindingInfo registry key, so CCS entries were recognized " +
                $"from the netsh block structure only: {ex.Message}");
        }

        return ports;
    }

    /// <summary>
    /// Adds any CCS port the registry knows about but the text table did not list, so a binding is
    /// never reported as having no mapping merely because its netsh block was missing or unparsable.
    /// </summary>
    private static IReadOnlyList<HttpSysSslMapping> IncludeRegistryCentralStoreEntries(
        IReadOnlyList<HttpSysSslMapping> mappings,
        IReadOnlySet<int> centralStorePorts)
    {
        var missing = centralStorePorts
            .Where(port => mappings.All(m => !string.Equals(
                m.Key, HttpSysSslMapping.CcsKey(port), StringComparison.OrdinalIgnoreCase)))
            .OrderBy(port => port)
            .Select(port => new HttpSysSslMapping
            {
                Key = HttpSysSslMapping.CcsKey(port),
                Kind = HttpSysMappingKind.CentralCertificateStore,
                Port = port
            })
            .ToList();

        return missing.Count == 0
            ? mappings
            : Sort(mappings.Concat(missing).ToList());
    }

    private static HttpSysSslMapping? BuildMapping(
        string endpoint,
        int configType,
        string thumbprint,
        string storeName,
        string applicationId)
    {
        var value = endpoint.Trim();

        // Port-only central certificate store entry ("ccs=443" / "Central Certificate Store : 443").
        if (configType is 3 or 4 &&
            int.TryParse(value, out var ccsPort) &&
            ccsPort is > 0 and <= 65535)
        {
            return new HttpSysSslMapping
            {
                Key = HttpSysSslMapping.CcsKey(ccsPort),
                Kind = HttpSysMappingKind.CentralCertificateStore,
                Port = ccsPort,
                CertificateThumbprint = thumbprint,
                StoreName = storeName,
                ApplicationId = applicationId
            };
        }

        if (!TryReadEndpoint(value, out var hostPart, out var port))
            return null;

        var hasHostName = !LooksLikeIpAddress(hostPart) && hostPart is not ("*" or "+");

        if (configType is 3 or 4)
        {
            return new HttpSysSslMapping
            {
                Key = hasHostName
                    ? HttpSysSslMapping.HostKey(hostPart, port)
                    : HttpSysSslMapping.CcsKey(port),
                Kind = hasHostName
                    ? HttpSysMappingKind.ScopedCentralCertificateStore
                    : HttpSysMappingKind.CentralCertificateStore,
                HostName = hasHostName ? hostPart.TrimEnd('.') : "",
                Port = port,
                CertificateThumbprint = thumbprint,
                StoreName = storeName,
                ApplicationId = applicationId
            };
        }

        if (hasHostName)
        {
            return new HttpSysSslMapping
            {
                Key = HttpSysSslMapping.HostKey(hostPart, port),
                Kind = HttpSysMappingKind.HostnamePort,
                HostName = hostPart.TrimEnd('.'),
                Port = port,
                CertificateThumbprint = thumbprint,
                StoreName = storeName,
                ApplicationId = applicationId
            };
        }

        return new HttpSysSslMapping
        {
            Key = HttpSysSslMapping.IpKey(hostPart, port),
            Kind = HttpSysMappingKind.IpPort,
            IpAddress = HttpSysSslMapping.NormalizeIp(hostPart),
            Port = port,
            CertificateThumbprint = thumbprint,
            StoreName = storeName,
            ApplicationId = applicationId
        };
    }

    private const string IisDefaultApplicationId = "{4dc3e181-e14b-4a21-b022-59fc669b0914}";

    /// <summary>
    /// Writes one HTTP.sys certificate mapping so a targeted rollback can put that mapping back
    /// without touching any other endpoint. The write is verified by re-reading the mappings,
    /// because netsh can report success without the mapping taking effect.
    /// </summary>
    public HttpSysWriteResult WriteMapping(
        string key,
        string thumbprint,
        string storeName,
        string applicationId)
    {
        if (!TryDescribeKey(key, out var keyParameter, out var keyError))
            return new HttpSysWriteResult { Succeeded = false, Message = keyError };

        if (!IsHexThumbprint(thumbprint))
            return new HttpSysWriteResult
            {
                Succeeded = false,
                Message = $"'{thumbprint}' is not a certificate hash, so {key} cannot be written."
            };

        var store = string.IsNullOrWhiteSpace(storeName) ? "My" : storeName;
        if (!IsSafeArgument(store) || !IsSafeArgument(keyParameter))
            return new HttpSysWriteResult
            {
                Succeeded = false,
                Message = "The endpoint or store name contains characters that cannot be passed to netsh safely."
            };

        HttpSysSslDiscovery current;
        try
        {
            current = GetSslMappings();
        }
        catch (Exception ex)
        {
            return new HttpSysWriteResult
            {
                Succeeded = false,
                Message = $"HTTP.sys mappings could not be read: {ex.Message}"
            };
        }

        if (!current.Succeeded)
            return new HttpSysWriteResult
            {
                Succeeded = false,
                Message = $"HTTP.sys mappings could not be read: {current.Error}"
            };

        var existing = current.Mappings.FirstOrDefault(m =>
            string.Equals(m.Key, key, StringComparison.OrdinalIgnoreCase));

        var verb = existing is null ? "add" : "update";
        var appId = IsApplicationId(applicationId)
            ? applicationId
            : existing is not null && IsApplicationId(existing.ApplicationId)
                ? existing.ApplicationId
                : IisDefaultApplicationId;

        var arguments = $"http {verb} sslcert {keyParameter} certhash={thumbprint.ToLowerInvariant()} " +
                        $"certstorename={store} appid={appId}";
        var usedCommand = arguments;

        var nativeSupported = false;
        var nativeError = "";
        if (Guid.TryParse(appId, out var parsedAppId) &&
            HttpSysNativeClient.TrySetMapping(
                key,
                Convert.FromHexString(thumbprint),
                store,
                parsedAppId,
                out nativeSupported,
                out nativeError))
        {
            usedCommand = $"httpapi.dll HttpSetServiceConfiguration ({key})";
        }
        else
        {
            try
            {
                RunNetsh(arguments);
            }
            catch (Exception ex)
            {
                var suffix = !nativeSupported || string.IsNullOrWhiteSpace(nativeError)
                    ? ""
                    : $" (native API also failed: {nativeError})";
                return new HttpSysWriteResult
                {
                    Succeeded = false,
                    Message = $"netsh {arguments} failed: {ex.Message}{suffix}",
                    Command = arguments
                };
            }
        }

        var after = GetSslMappings();
        if (!after.Succeeded)
            return new HttpSysWriteResult
            {
                Succeeded = false,
                Message = $"HTTP.sys write reported success but the mapping could not be re-read: {after.Error}",
                Command = usedCommand
            };

        var written = after.Mappings.FirstOrDefault(m =>
            string.Equals(m.Key, key, StringComparison.OrdinalIgnoreCase));

        if (written is null)
            return new HttpSysWriteResult
            {
                Succeeded = false,
                Message = $"HTTP.sys write reported success but no mapping exists for {key}.",
                Command = usedCommand
            };

        if (IisService.Normalize(written.CertificateThumbprint) != IisService.Normalize(thumbprint))
            return new HttpSysWriteResult
            {
                Succeeded = false,
                Message = $"HTTP.sys write reported success but {key} serves {written.ServedCertificate}.",
                Command = usedCommand
            };

        return new HttpSysWriteResult
        {
            Succeeded = true,
            Message = $"{key} now serves {thumbprint} from store '{store}' ({verb}).",
            Command = usedCommand
        };
    }

    /// <summary>
    /// Removes one orphan IP:port or hostname:port HTTP.sys SSL mapping and confirms via re-read
    /// that it is gone. CCS port entries are never deleted here.
    /// </summary>
    public HttpSysWriteResult DeleteMapping(string key)
    {
        if (!TryDescribeKey(key, out var keyParameter, out var keyError))
            return new HttpSysWriteResult { Succeeded = false, Message = keyError };

        if (!IsSafeArgument(keyParameter))
            return new HttpSysWriteResult
            {
                Succeeded = false,
                Message = "The endpoint contains characters that cannot be passed to netsh safely."
            };

        var arguments = $"http delete sslcert {keyParameter}";
        var usedCommand = arguments;

        if (HttpSysNativeClient.TryDeleteMapping(key, out var nativeSupported, out var nativeError))
        {
            usedCommand = $"httpapi.dll HttpDeleteServiceConfiguration ({key})";
        }
        else
        {
            try
            {
                RunNetsh(arguments);
            }
            catch (Exception ex)
            {
                var suffix = !nativeSupported || string.IsNullOrWhiteSpace(nativeError)
                    ? ""
                    : $" (native API also failed: {nativeError})";
                return new HttpSysWriteResult
                {
                    Succeeded = false,
                    Message = $"netsh {arguments} failed: {ex.Message}{suffix}",
                    Command = arguments
                };
            }
        }

        var after = GetSslMappings();
        if (!after.Succeeded)
            return new HttpSysWriteResult
            {
                Succeeded = false,
                Message = $"HTTP.sys delete reported success but mappings could not be re-read: {after.Error}",
                Command = usedCommand
            };

        var stillThere = after.Mappings.Any(m =>
            string.Equals(m.Key, key, StringComparison.OrdinalIgnoreCase));

        return stillThere
            ? new HttpSysWriteResult
            {
                Succeeded = false,
                Message = $"HTTP.sys delete reported success but {key} is still present in HTTP.sys.",
                Command = usedCommand
            }
            : new HttpSysWriteResult
            {
                Succeeded = true,
                Message = $"Removed HTTP.sys mapping {key}.",
                Command = usedCommand
            };
    }

    /// <summary>Maps a discovery key back to the netsh parameter that addresses it.</summary>
    private static bool TryDescribeKey(string key, out string parameter, out string error)
    {
        parameter = "";
        error = "";

        if (key.StartsWith("ccs:", StringComparison.OrdinalIgnoreCase))
        {
            error = "Central certificate store mappings cannot be written by this tool.";
            return false;
        }

        var separator = key.LastIndexOf(':');
        if (separator <= 0 ||
            !int.TryParse(key[(separator + 1)..], out var port) ||
            port is <= 0 or > 65535)
        {
            error = $"'{key}' is not an endpoint key that netsh can address.";
            return false;
        }

        var host = key[..separator];
        parameter = LooksLikeIpAddress(host) || host is "*" or "+"
            ? $"ipport={HttpSysSslMapping.NormalizeIp(host)}:{port}"
            : $"hostnameport={host}:{port}";

        return true;
    }

    private static bool IsSafeArgument(string value) =>
        value.Length > 0 && value.All(c => char.IsLetterOrDigit(c) ||
                                           c is '.' or ':' or '-' or '_' or '=' or '[' or ']' or '{' or '}');

    private static string RunNetsh(string arguments)
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = Path.Combine(Environment.SystemDirectory, "netsh.exe"),
            Arguments = arguments,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };

        using var process = Process.Start(startInfo)
            ?? throw new InvalidOperationException("netsh.exe could not be started.");

        // Read asynchronously so a long binding list cannot fill the pipe and deadlock.
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();

        if (!process.WaitForExit(NetshTimeoutMilliseconds))
        {
            try { process.Kill(true); } catch { /* best effort */ }
            throw new TimeoutException(
                $"netsh {arguments} did not complete within {NetshTimeoutMilliseconds / 1000} seconds.");
        }

        var output = stdout.GetAwaiter().GetResult();
        var error = stderr.GetAwaiter().GetResult();

        if (process.ExitCode != 0)
            throw new InvalidOperationException(
                $"netsh {arguments} failed with exit code {process.ExitCode}. {error.Trim()}".Trim());

        return output;
    }

    private static bool TrySplitField(string line, out string label, out string value)
    {
        label = "";
        value = "";

        // Split on the first colon that is surrounded by whitespace. The value itself may
        // contain colons ("0.0.0.0:443", "[::]:443"), which are not surrounded by spaces.
        for (var i = 1; i < line.Length - 1; i++)
        {
            if (line[i] != ':' || !char.IsWhiteSpace(line[i - 1]) || !char.IsWhiteSpace(line[i + 1]))
                continue;

            label = line[..i].Trim();
            value = line[(i + 1)..].Trim();
            return label.Length > 0 && value.Length > 0;
        }

        return false;
    }

    private static bool TryReadEndpoint(string value, out string hostPart, out int port)
    {
        hostPart = "";
        port = 0;

        var trimmed = value.Trim();
        var separator = trimmed.LastIndexOf(':');
        if (separator <= 0 || separator == trimmed.Length - 1)
            return false;

        hostPart = trimmed[..separator].Trim();
        return hostPart.Length > 0 &&
               int.TryParse(trimmed[(separator + 1)..], out port) &&
               port is > 0 and <= 65535;
    }

    private static string ReadStoreName(List<(string Label, string Value)> fields, string applicationId)
    {
        if (applicationId.Length == 0)
            return "";

        var index = fields.FindIndex(f => f.Value == applicationId);
        if (index < 0 || index + 1 >= fields.Count)
            return "";

        var value = fields[index + 1].Value.Trim();
        return value.Equals("(null)", StringComparison.OrdinalIgnoreCase) ? "" : value;
    }

    private static string DecodeHash(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return "";

        var trimmed = value.Trim();
        if (IsHexThumbprint(trimmed))
            return trimmed.ToLowerInvariant();

        try
        {
            return Convert.ToHexString(Convert.FromBase64String(trimmed)).ToLowerInvariant();
        }
        catch (FormatException)
        {
            return "";
        }
    }

    private static string? ReadString(JsonElement element, string property) =>
        element.TryGetProperty(property, out var value) && value.ValueKind == JsonValueKind.String
            ? value.GetString()
            : null;

    private static bool IsHexThumbprint(string value) =>
        value.Length is 40 or 64 && value.All(Uri.IsHexDigit);

    private static bool IsApplicationId(string value) =>
        value.Length == 38 &&
        value.StartsWith('{') &&
        value.EndsWith('}') &&
        value[1..^1].All(c => Uri.IsHexDigit(c) || c == '-');

    private static bool LooksLikeIpAddress(string host)
    {
        var trimmed = host.Trim('[', ']');
        return (trimmed.Contains('.') || trimmed.Contains(':')) && IPAddress.TryParse(trimmed, out _);
    }

    private static IReadOnlyList<HttpSysSslMapping> Sort(List<HttpSysSslMapping> mappings) =>
        mappings.OrderBy(m => m.Key, StringComparer.OrdinalIgnoreCase).ToList();
}
