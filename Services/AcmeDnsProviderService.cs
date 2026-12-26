using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace MicronIISSSLManager.Services;

public enum AcmeDnsProviderKind
{
    Manual = 0,
    Cloudflare = 1,
    Webhook = 2
}

public sealed record DnsChallengeOperationResult(bool Ok, string Message, string RecordHandle = "");

/// <summary>
/// Pure C# DNS-01 TXT automation (Cloudflare API v4 &amp; generic HTTPS webhooks) and HTTP-01
/// <c>.well-known\acme-challenge\web.config</c> isolation helper so Let's Encrypt renewals work
/// cleanly behind URL Rewrite / ASP.NET and unattended wildcard renewals can run via CLI.
/// </summary>
public sealed class AcmeDnsProviderService : IDisposable
{
    private const string ChallengeWebConfigContent = """
        <?xml version="1.0" encoding="utf-8"?>
        <configuration>
          <system.webServer>
            <handlers>
              <clear />
              <add name="StaticFile" path="*" verb="GET,HEAD" modules="StaticFileModule" resourceType="Either" requireAccess="Read" />
            </handlers>
            <staticContent>
              <remove fileExtension="." />
              <mimeMap fileExtension="." mimeType="text/plain" />
            </staticContent>
          </system.webServer>
        </configuration>
        """;

    private readonly HttpMessageInvoker _http;
    private readonly bool _ownsHttp;

    public AcmeDnsProviderService(HttpMessageInvoker? httpClient = null)
    {
        if (httpClient is not null)
        {
            _http = httpClient;
            _ownsHttp = false;
        }
        else
        {
            var client = new HttpClient(AppSettingsService.CreateHttpHandler()) { Timeout = TimeSpan.FromSeconds(25) };
            client.DefaultRequestHeaders.UserAgent.ParseAdd($"MICRO-ISS-Manager/{AppInfo.Version}");
            _http = client;
            _ownsHttp = true;
        }
    }

    public static string? StageTemporaryChallengeWebConfig(string challengeDir)
    {
        var path = Path.Combine(challengeDir, "web.config");
        if (File.Exists(path))
            return null;

        File.WriteAllText(path, ChallengeWebConfigContent, new UTF8Encoding(false));
        return path;
    }

    public static bool SiteHasPotentialRewriteInterference(string sitePhysicalPath)
    {
        try
        {
            var webConfig = Path.Combine(sitePhysicalPath, "web.config");
            if (!File.Exists(webConfig))
                return false;

            var text = File.ReadAllText(webConfig);
            return text.Contains("<rewrite", StringComparison.OrdinalIgnoreCase) &&
                   !text.Contains("acme-challenge", StringComparison.OrdinalIgnoreCase);
        }
        catch
        {
            return false;
        }
    }

    public async Task<DnsChallengeOperationResult> PresentTxtAsync(
        AcmeDnsProviderKind kind,
        string targetOrUrl,
        string apiToken,
        string recordName,
        string txtValue,
        CancellationToken cancellationToken = default)
    {
        try
        {
            if (kind == AcmeDnsProviderKind.Cloudflare)
                return await CreateCloudflareTxtAsync(targetOrUrl, apiToken, recordName, txtValue, cancellationToken).ConfigureAwait(false);

            if (kind == AcmeDnsProviderKind.Webhook)
                return await PostWebhookAsync(targetOrUrl, apiToken, "present", recordName, txtValue, cancellationToken).ConfigureAwait(false);

            return new DnsChallengeOperationResult(false, "Manual DNS-01 selected.");
        }
        catch (Exception ex)
        {
            return new DnsChallengeOperationResult(false, ex.Message);
        }
    }

    public async Task CleanupTxtAsync(
        AcmeDnsProviderKind kind,
        string targetOrUrl,
        string apiToken,
        string recordName,
        string txtValue,
        string recordHandle,
        CancellationToken cancellationToken = default)
    {
        try
        {
            if (kind == AcmeDnsProviderKind.Cloudflare && !string.IsNullOrWhiteSpace(recordHandle))
            {
                var url = $"https://api.cloudflare.com/client/v4/zones/{Uri.EscapeDataString(targetOrUrl.Trim())}/dns_records/{Uri.EscapeDataString(recordHandle)}";
                using var req = new HttpRequestMessage(HttpMethod.Delete, url);
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiToken.Trim());
                using var _ = await _http.SendAsync(req, cancellationToken).ConfigureAwait(false);
            }
            else if (kind == AcmeDnsProviderKind.Webhook)
            {
                _ = await PostWebhookAsync(targetOrUrl, apiToken, "cleanup", recordName, txtValue, cancellationToken).ConfigureAwait(false);
            }
        }
        catch
        {
            // Cleanup failures must not discard a newly issued certificate.
        }
        finally
        {
            // Disposal is handled via IDisposable / Dispose().
        }
    }

    public void Dispose()
    {
        if (_ownsHttp && _http is IDisposable disp)
            disp.Dispose();
    }

    private async Task<DnsChallengeOperationResult> CreateCloudflareTxtAsync(
        string zoneId,
        string apiToken,
        string recordName,
        string txtValue,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(zoneId) || string.IsNullOrWhiteSpace(apiToken))
            return new DnsChallengeOperationResult(false, "Cloudflare Zone ID and API Token are required.");

        var url = $"https://api.cloudflare.com/client/v4/zones/{Uri.EscapeDataString(zoneId.Trim())}/dns_records";
        var payload = JsonSerializer.Serialize(new
        {
            type = "TXT",
            name = recordName,
            content = txtValue,
            ttl = 60
        });

        using var req = new HttpRequestMessage(HttpMethod.Post, url)
        {
            Content = new StringContent(payload, Encoding.UTF8, "application/json")
        };
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiToken.Trim());

        using var resp = await _http.SendAsync(req, cancellationToken).ConfigureAwait(false);
        var body = await resp.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);

        if (!resp.IsSuccessStatusCode)
            return new DnsChallengeOperationResult(false, $"Cloudflare API returned HTTP {(int)resp.StatusCode}: {body}");

        using var doc = JsonDocument.Parse(body);
        var ok = doc.RootElement.TryGetProperty("success", out var s) && s.ValueKind == JsonValueKind.True;
        var id = doc.RootElement.TryGetProperty("result", out var res) && res.TryGetProperty("id", out var idEl)
            ? idEl.GetString() ?? ""
            : "";

        return ok
            ? new DnsChallengeOperationResult(true, $"Created Cloudflare TXT record {recordName} (ID {id}).", id)
            : new DnsChallengeOperationResult(false, $"Cloudflare rejected TXT record creation: {body}");
    }

    private async Task<DnsChallengeOperationResult> PostWebhookAsync(
        string webhookUrl,
        string bearerToken,
        string action,
        string recordName,
        string txtValue,
        CancellationToken cancellationToken)
    {
        if (!Uri.TryCreate(webhookUrl?.Trim(), UriKind.Absolute, out var uri) ||
            (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp))
        {
            return new DnsChallengeOperationResult(false, "DNS webhook URL must be a valid http:// or https:// address.");
        }

        var payload = JsonSerializer.Serialize(new
        {
            action,
            txtName = recordName,
            txtValue
        });

        using var req = new HttpRequestMessage(HttpMethod.Post, uri)
        {
            Content = new StringContent(payload, Encoding.UTF8, "application/json")
        };
        if (!string.IsNullOrWhiteSpace(bearerToken))
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearerToken.Trim());

        using var resp = await _http.SendAsync(req, cancellationToken).ConfigureAwait(false);
        var body = await resp.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        return resp.IsSuccessStatusCode
            ? new DnsChallengeOperationResult(true, $"DNS webhook '{action}' succeeded for {recordName}.")
            : new DnsChallengeOperationResult(false, $"DNS webhook returned HTTP {(int)resp.StatusCode}: {body}");
    }

    public static string SaveProtectedSecret(string secretId, string secretValue, string? secretsFilePath = null)
    {
        var path = secretsFilePath ?? DefaultSecretsPath();
        var map = LoadSecretMap(path);
        var encrypted = ProtectedData.Protect(Encoding.UTF8.GetBytes(secretValue), null, DataProtectionScope.CurrentUser);
        map[secretId] = Convert.ToBase64String(encrypted);

        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrWhiteSpace(dir))
            Directory.CreateDirectory(dir);
        File.WriteAllText(path, JsonSerializer.Serialize(map));
        return secretId;
    }

    public static string? LoadProtectedSecret(string secretId, string? secretsFilePath = null)
    {
        if (string.IsNullOrWhiteSpace(secretId))
            return null;

        var path = secretsFilePath ?? DefaultSecretsPath();
        var map = LoadSecretMap(path);
        if (!map.TryGetValue(secretId, out var b64))
            return null;

        try
        {
            var plain = ProtectedData.Unprotect(Convert.FromBase64String(b64), null, DataProtectionScope.CurrentUser);
            return Encoding.UTF8.GetString(plain);
        }
        catch
        {
            return null;
        }
    }

    private static Dictionary<string, string> LoadSecretMap(string path)
    {
        if (!File.Exists(path))
            return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        try
        {
            return JsonSerializer.Deserialize<Dictionary<string, string>>(File.ReadAllText(path))
                   ?? new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        }
        catch
        {
            return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        }
    }

    private static string DefaultSecretsPath() => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "MicronIISSSLManager",
        "acme-dns-secrets.json");
}
