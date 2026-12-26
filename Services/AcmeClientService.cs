using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

public sealed record AcmeOrderRequest(
    IReadOnlyList<string> Domains,
    string SitePhysicalPath,
    string Email = "",
    bool UseStaging = false,
    string FriendlyName = "",
    string CustomDirectoryUrl = "",
    string EabKeyId = "",
    string EabHmacKey = "",
    bool UseDns01 = false,
    Func<string, string, CancellationToken, Task<bool>>? PromptDns01Txt = null,
    AcmeDnsProviderKind DnsProviderKind = AcmeDnsProviderKind.Manual,
    string DnsConfigTarget = "",
    string DnsApiToken = "",
    int DnsPropagationWaitSeconds = 12);

public sealed record AcmeOrderResult(
    bool Ok,
    string Error,
    string Thumbprint,
    string Subject,
    DateTimeOffset NotAfter,
    IReadOnlyList<string> Domains,
    string OrderUrl,
    IReadOnlyList<string> LogLines,
    byte[]? IssuedPfxBytes = null);

public sealed record AcmeManagedEntry(
    string SiteName,
    long SiteId,
    string BindingInformation,
    IReadOnlyList<string> Domains,
    string SitePhysicalPath,
    string Email,
    bool UseStaging,
    string LastThumbprint,
    DateTimeOffset ExpiresUtc,
    DateTimeOffset LastRenewedUtc,
    string CustomDirectoryUrl = "",
    string EabKeyId = "",
    bool UseDns01 = false,
    AcmeDnsProviderKind DnsProviderKind = AcmeDnsProviderKind.Manual,
    string DnsConfigTarget = "",
    string DnsSecretId = "");

public sealed record AcmeBatchRenewResult(
    int CheckedCount,
    int RenewedCount,
    int FailedCount,
    IReadOnlyList<string> Messages);

/// <summary>
/// Pure C# RFC 8555 ACME v2 client supporting Let's Encrypt HTTP-01 domain validation
/// using IIS site root challenge files (<c>.well-known\acme-challenge\&lt;token&gt;</c>), ES256 JWS
/// account signing, and direct import into <c>LocalMachine\My</c> with zero external tools.
/// </summary>
public sealed partial class AcmeClientService
{
    public const string LetsEncryptProductionDirectory = "https://acme-v02.api.letsencrypt.org/directory";
    public const string LetsEncryptStagingDirectory = "https://acme-staging-v02.api.letsencrypt.org/directory";
    private static readonly JsonSerializerOptions JsonIndented = new() { WriteIndented = true };

    [GeneratedRegex(@"^[A-Za-z0-9_\-]+$")]
    private static partial Regex SafeChallengeTokenRegex();

    [GeneratedRegex(@"^[A-Za-z0-9.\-]+$")]
    private static partial Regex SafeDnsHostRegex();

    private readonly HttpMessageInvoker _http;
    private readonly bool _ownsHttp;

    public AcmeClientService(HttpMessageInvoker? httpClient = null)
    {
        if (httpClient is not null)
        {
            _http = httpClient;
            _ownsHttp = false;
        }
        else
        {
            var client = new HttpClient(AppSettingsService.CreateHttpHandler()) { Timeout = TimeSpan.FromSeconds(30) };
            client.DefaultRequestHeaders.UserAgent.ParseAdd($"MICRO-ISS-Manager/{AppInfo.Version}");
            _http = client;
            _ownsHttp = true;
        }
    }

    public async Task<AcmeOrderResult> IssueAndInstallAsync(
        AcmeOrderRequest request,
        Action<string>? onProgress = null,
        CancellationToken cancellationToken = default)
    {
        var logs = new List<string>();
        void Log(string line)
        {
            logs.Add($"[{DateTime.Now:HH:mm:ss}] {line}");
            onProgress?.Invoke(line);
        }

        var domains = (request.Domains ?? Array.Empty<string>())
            .Select(d => d.Trim().ToLowerInvariant())
            .Where(d => d.Length > 0)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (domains.Count == 0)
            return Fail("Enter at least one public domain name (e.g. app.example.com).", logs);

        foreach (var d in domains)
        {
            if (d.StartsWith("*.", StringComparison.Ordinal))
            {
                if (!request.UseDns01)
                    return Fail($"Wildcard domain '{d}' requires DNS-01 validation (enable DNS-01 under Enterprise / Wildcard options).", logs);

                var baseHost = d[2..];
                if (!SafeDnsHostRegex().IsMatch(baseHost) || !baseHost.Contains('.', StringComparison.Ordinal))
                    return Fail($"'{d}' is not a valid wildcard DNS domain name.", logs);
            }
            else if (!SafeDnsHostRegex().IsMatch(d) || !d.Contains('.', StringComparison.Ordinal))
            {
                return Fail($"'{d}' is not a valid public DNS hostname for ACME validation.", logs);
            }
        }

        var siteRoot = Environment.ExpandEnvironmentVariables((request.SitePhysicalPath ?? "").Trim());
        if (!request.UseDns01 && (siteRoot.Length == 0 || !Directory.Exists(siteRoot)))
            return Fail($"The IIS website folder was not found on disk: {siteRoot}", logs);

        var customDir = (request.CustomDirectoryUrl ?? "").Trim();
        var directoryUrl = customDir.Length > 0
            ? customDir
            : request.UseStaging ? LetsEncryptStagingDirectory : LetsEncryptProductionDirectory;

        if (!Uri.TryCreate(directoryUrl, UriKind.Absolute, out var dirUri) || dirUri.Scheme != Uri.UriSchemeHttps)
            return Fail("ACME Directory URL must use https://.", logs);

        var createdChallengeFiles = new List<string>();
        var createdDirectories = new List<string>();
        var pendingDnsCleanups = new List<(AcmeDnsProviderKind Kind, string Target, string ApiToken, string RecordName, string TxtValue, string RecordHandle)>();

        try
        {
            var envLabel = customDir.Length > 0
                ? $"custom ACME directory ({dirUri.Host})"
                : request.UseStaging ? "Let's Encrypt Staging" : "Let's Encrypt Production";
            Log($"Connecting to {envLabel}...");
            var directoryJson = await GetStringAsync(directoryUrl, cancellationToken);
            using var dirDoc = JsonDocument.Parse(directoryJson);
            var root = dirDoc.RootElement;

            var newNonceUrl = ReadRequiredString(root, "newNonce");
            var newAccountUrl = ReadRequiredString(root, "newAccount");
            var newOrderUrl = ReadRequiredString(root, "newOrder");

            var nonce = await FetchNonceAsync(newNonceUrl, cancellationToken);
            using var accountKey = LoadOrCreateAccountKey(request.UseStaging, customDir, Log);
            var ecPub = accountKey.ExportParameters(includePrivateParameters: false);

            Log("Registering or loading ACME account...");
            var accountPayloadObj = new Dictionary<string, object> { ["termsOfServiceAgreed"] = true };
            if (!string.IsNullOrWhiteSpace(request.Email))
                accountPayloadObj["contact"] = new[] { $"mailto:{request.Email.Trim()}" };

            var eabKid = (request.EabKeyId ?? "").Trim();
            var eabHmac = (request.EabHmacKey ?? "").Trim();
            if (eabKid.Length > 0 || eabHmac.Length > 0)
            {
                if (eabKid.Length == 0 || eabHmac.Length == 0)
                    return Fail("Both EAB Key ID and EAB HMAC Key are required when using External Account Binding.", logs);

                accountPayloadObj["externalAccountBinding"] = CreateEabJwsObject(newAccountUrl, eabKid, eabHmac, ecPub);
                Log($"Attached External Account Binding (KID: {eabKid}).");
            }

            var acctResp = await PostJwsAsync(
                newAccountUrl,
                JsonSerializer.Serialize(accountPayloadObj),
                accountKey,
                ecPub,
                kid: null,
                nonce,
                cancellationToken);
            nonce = acctResp.NextNonce;
            if (!acctResp.IsSuccess || string.IsNullOrWhiteSpace(acctResp.Location))
                return Fail($"ACME account registration failed ({acctResp.StatusCode}): {ExtractAcmeError(acctResp.Body)}", logs);

            var kid = acctResp.Location!;
            Log("Creating ACME certificate order...");
            var orderPayload = JsonSerializer.Serialize(new
            {
                identifiers = domains.Select(d => new { type = "dns", value = d }).ToArray()
            });

            var orderResp = await PostJwsAsync(newOrderUrl, orderPayload, accountKey, ecPub, kid, nonce, cancellationToken);
            nonce = orderResp.NextNonce;
            if (!orderResp.IsSuccess || string.IsNullOrWhiteSpace(orderResp.Location))
                return Fail($"ACME newOrder failed ({orderResp.StatusCode}): {ExtractAcmeError(orderResp.Body)}", logs);

            var orderUrl = orderResp.Location!;
            string finalizeUrl;
            var authzUrls = new List<string>();
            using (var orderDoc = JsonDocument.Parse(orderResp.Body))
            {
                finalizeUrl = ReadRequiredString(orderDoc.RootElement, "finalize");
                if (orderDoc.RootElement.TryGetProperty("authorizations", out var authzEl) &&
                    authzEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (var item in authzEl.EnumerateArray())
                    {
                        if (item.ValueKind == JsonValueKind.String && item.GetString() is { Length: > 0 } u)
                            authzUrls.Add(u);
                    }
                }
            }

            foreach (var authzUrl in authzUrls)
            {
                var authzResp = await PostJwsAsync(authzUrl, "", accountKey, ecPub, kid, nonce, cancellationToken);
                nonce = authzResp.NextNonce;
                if (!authzResp.IsSuccess)
                    return Fail($"Failed to read ACME authorization ({authzResp.StatusCode}): {ExtractAcmeError(authzResp.Body)}", logs);

                using var authDoc = JsonDocument.Parse(authzResp.Body);
                var status = authDoc.RootElement.TryGetProperty("status", out var st) ? st.GetString() : "";
                var idValue = authDoc.RootElement.TryGetProperty("identifier", out var idEl) &&
                              idEl.TryGetProperty("value", out var valEl)
                    ? valEl.GetString() ?? ""
                    : "";

                if (string.Equals(status, "valid", StringComparison.OrdinalIgnoreCase))
                {
                    Log($"Domain '{idValue}' is already pre-authorized.");
                    continue;
                }

                var desiredType = request.UseDns01 ? "dns-01" : "http-01";
                string? challengeUrl = null;
                string? token = null;
                if (authDoc.RootElement.TryGetProperty("challenges", out var chArr) &&
                    chArr.ValueKind == JsonValueKind.Array)
                {
                    foreach (var ch in chArr.EnumerateArray())
                    {
                        var type = ch.TryGetProperty("type", out var tEl) ? tEl.GetString() : "";
                        if (!string.Equals(type, desiredType, StringComparison.OrdinalIgnoreCase))
                            continue;
                        challengeUrl = ch.TryGetProperty("url", out var uEl) ? uEl.GetString() : null;
                        token = ch.TryGetProperty("token", out var tokEl) ? tokEl.GetString() : null;
                        break;
                    }
                }

                if (string.IsNullOrWhiteSpace(challengeUrl) || string.IsNullOrWhiteSpace(token))
                    return Fail($"ACME server did not offer a {desiredType} challenge for '{idValue}'.", logs);

                if (request.UseDns01)
                {
                    var cleanDomain = idValue.StartsWith("*.", StringComparison.Ordinal) ? idValue[2..] : idValue;
                    var recordName = $"_acme-challenge.{cleanDomain}";
                    var txtValue = ComputeDns01TxtValue(token, ecPub);
                    Log($"DNS-01 TXT required: {recordName} = {txtValue}");

                    if (request.DnsProviderKind != AcmeDnsProviderKind.Manual &&
                        !string.IsNullOrWhiteSpace(request.DnsConfigTarget))
                    {
                        using var dnsSvc = new AcmeDnsProviderService();
                        var dnsCreate = await dnsSvc.PresentTxtAsync(
                            request.DnsProviderKind,
                            request.DnsConfigTarget,
                            request.DnsApiToken,
                            recordName,
                            txtValue,
                            cancellationToken);
                        if (!dnsCreate.Ok)
                            return Fail($"Automated DNS-01 update failed: {dnsCreate.Message}", logs);

                        Log(dnsCreate.Message);
                        pendingDnsCleanups.Add((request.DnsProviderKind, request.DnsConfigTarget, request.DnsApiToken, recordName, txtValue, dnsCreate.RecordHandle));
                        var waitSec = Math.Clamp(request.DnsPropagationWaitSeconds, 1, 60);
                        Log($"Waiting {waitSec}s for DNS TXT propagation...");
                        await Task.Delay(TimeSpan.FromSeconds(waitSec), cancellationToken);
                    }
                    else
                    {
                        if (request.PromptDns01Txt is null)
                            return Fail($"DNS-01 requires confirming TXT record {recordName} = {txtValue}.", logs);

                        var confirmed = await request.PromptDns01Txt(recordName, txtValue, cancellationToken);
                        if (!confirmed)
                            return Fail("DNS-01 verification cancelled before TXT check.", logs);
                    }
                }
                else
                {
                    var keyAuth = ComputeHttp01KeyAuthorization(token, ecPub);
                    var writeResult = WriteHttp01ChallengeFile(siteRoot, token, keyAuth);
                    var stagedWebConfig = AcmeDnsProviderService.StageTemporaryChallengeWebConfig(Path.GetDirectoryName(writeResult.ChallengeFilePath)!);
                    if (stagedWebConfig is not null)
                        createdChallengeFiles.Add(stagedWebConfig);
                    createdChallengeFiles.Add(writeResult.ChallengeFilePath);
                    if (writeResult.CreatedChallengeDir is not null)
                        createdDirectories.Add(writeResult.CreatedChallengeDir);
                    if (writeResult.CreatedWellKnownDir is not null)
                        createdDirectories.Add(writeResult.CreatedWellKnownDir);

                    Log($"Placed HTTP-01 challenge file for '{idValue}' at .well-known\\acme-challenge\\{token}");
                }

                var trigResp = await PostJwsAsync(challengeUrl, "{}", accountKey, ecPub, kid, nonce, cancellationToken);
                nonce = trigResp.NextNonce;
                if (!trigResp.IsSuccess)
                    return Fail($"Failed to start {desiredType.ToUpperInvariant()} verification for '{idValue}': {ExtractAcmeError(trigResp.Body)}", logs);

                Log($"Waiting for CA to verify '{idValue}' via {desiredType.ToUpperInvariant()}...");
                var pollAuth = await PollUntilStatusAsync(
                    authzUrl,
                    accountKey,
                    ecPub,
                    kid,
                    nonce,
                    targetStatus: "valid",
                    label: $"Authorization for {idValue}",
                    cancellationToken);
                nonce = pollAuth.NextNonce;

                if (pollAuth.FinalBody.Length == 0)
                    return Fail($"Timed out waiting for domain verification of '{idValue}'.", logs);
            }

            Log("Generating 2048-bit RSA key pair and Certificate Signing Request...");
            using var domainRsa = RSA.Create(2048);
            var csrDer = BuildCsrDer(domains, domainRsa);
            var finalizePayload = JsonSerializer.Serialize(new { csr = Base64UrlEncode(csrDer) });

            var finResp = await PostJwsAsync(finalizeUrl, finalizePayload, accountKey, ecPub, kid, nonce, cancellationToken);
            nonce = finResp.NextNonce;
            if (!finResp.IsSuccess)
                return Fail($"Order finalization failed ({finResp.StatusCode}): {ExtractAcmeError(finResp.Body)}", logs);

            Log("Finalizing certificate order with CA...");
            var pollOrder = await PollUntilStatusAsync(
                orderUrl,
                accountKey,
                ecPub,
                kid,
                nonce,
                targetStatus: "valid",
                label: "Certificate order",
                cancellationToken);
            nonce = pollOrder.NextNonce;

            if (pollOrder.FinalBody.Length == 0)
                return Fail("Timed out waiting for ACME order finalization.", logs);

            string certUrl;
            using (var ordDoc = JsonDocument.Parse(pollOrder.FinalBody))
            {
                certUrl = ReadRequiredString(ordDoc.RootElement, "certificate");
            }

            Log("Downloading signed certificate chain...");
            var certResp = await PostJwsAsync(certUrl, "", accountKey, ecPub, kid, nonce, cancellationToken, accept: "application/pem-certificate-chain");
            if (!certResp.IsSuccess || string.IsNullOrWhiteSpace(certResp.Body))
                return Fail($"Certificate download failed ({certResp.StatusCode}): {ExtractAcmeError(certResp.Body)}", logs);

            var friendly = string.IsNullOrWhiteSpace(request.FriendlyName)
                ? $"{domains[0]} (ACME {(request.UseStaging ? "Staging" : "Let's Encrypt")})"
                : request.FriendlyName.Trim();

            var pfxBytes = BuildPkcs12FromPemChain(certResp.Body, domainRsa, friendly);
            var installed = InstallPfxToLocalMachine(pfxBytes, "", friendly);
            Log($"Installed certificate {installed.Thumbprint} (expires {installed.NotAfter:yyyy-MM-dd}) into LocalMachine\\My.");

            return new AcmeOrderResult(
                true,
                "",
                installed.Thumbprint,
                installed.Subject,
                installed.NotAfter,
                domains,
                orderUrl,
                logs,
                pfxBytes);
        }
        catch (OperationCanceledException)
        {
            Log("ACME issuance was cancelled.");
            return Fail("Certificate request cancelled.", logs);
        }
        catch (Exception ex)
        {
            Log($"Error: {ex.Message}");
            return Fail(ex.Message, logs);
        }
        finally
        {
            foreach (var pendingDns in pendingDnsCleanups)
            {
                try
                {
                    using var dnsSvc = new AcmeDnsProviderService();
                    await dnsSvc.CleanupTxtAsync(
                        pendingDns.Kind,
                        pendingDns.Target,
                        pendingDns.ApiToken,
                        pendingDns.RecordName,
                        pendingDns.TxtValue,
                        pendingDns.RecordHandle,
                        CancellationToken.None).ConfigureAwait(false);
                }
                catch
                {
                    // Cleanup must never mask issuance outcomes.
                }
            }

            foreach (var file in createdChallengeFiles)
                CleanupHttp01ChallengeFile(file);

            foreach (var dir in createdDirectories)
            {
                try
                {
                    if (Directory.Exists(dir) && Directory.GetFileSystemEntries(dir).Length == 0)
                        Directory.Delete(dir, recursive: false);
                }
                catch
                {
                    // Best-effort cleanup of empty .well-known folders.
                }
            }

            if (_ownsHttp && _http is IDisposable disp)
                disp.Dispose();
        }
    }

    public static string Base64UrlEncode(ReadOnlySpan<byte> data)
    {
        return Convert.ToBase64String(data)
            .TrimEnd('=')
            .Replace('+', '-')
            .Replace('/', '_');
    }

    public static string ComputeJwkThumbprint(ECParameters ecPublic)
    {
        var x = PadCoordinate(ecPublic.Q.X, 32);
        var y = PadCoordinate(ecPublic.Q.Y, 32);
        var canonical =
            $"{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{Base64UrlEncode(x)}\",\"y\":\"{Base64UrlEncode(y)}\"}}";
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(canonical));
        return Base64UrlEncode(hash);
    }

    public static string ComputeHttp01KeyAuthorization(string token, ECParameters ecPublic)
    {
        if (string.IsNullOrWhiteSpace(token) || !SafeChallengeTokenRegex().IsMatch(token))
            throw new ArgumentException("Challenge token contains invalid characters.", nameof(token));

        return $"{token}.{ComputeJwkThumbprint(ecPublic)}";
    }

    public static string CreateJwsBody(string protectedHeaderJson, string payloadJsonOrEmpty, ECDsa accountKey)
    {
        var protectedB64 = Base64UrlEncode(Encoding.UTF8.GetBytes(protectedHeaderJson));
        var payloadB64 = string.IsNullOrEmpty(payloadJsonOrEmpty)
            ? ""
            : Base64UrlEncode(Encoding.UTF8.GetBytes(payloadJsonOrEmpty));

        var signingInput = Encoding.ASCII.GetBytes($"{protectedB64}.{payloadB64}");
        var sig = accountKey.SignData(signingInput, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        return JsonSerializer.Serialize(new
        {
            @protected = protectedB64,
            payload = payloadB64,
            signature = Base64UrlEncode(sig)
        });
    }

    public static string ResolveWellKnownChallengePath(string sitePhysicalPath, string token)
    {
        if (string.IsNullOrWhiteSpace(token) || !SafeChallengeTokenRegex().IsMatch(token))
            throw new ArgumentException("Challenge token contains unsafe characters.", nameof(token));

        var expandedRoot = Path.GetFullPath(Environment.ExpandEnvironmentVariables(sitePhysicalPath.Trim()));
        var challengeDir = Path.Combine(expandedRoot, ".well-known", "acme-challenge");
        return Path.Combine(challengeDir, token);
    }

    public static (string ChallengeFilePath, string? CreatedChallengeDir, string? CreatedWellKnownDir) WriteHttp01ChallengeFile(
        string sitePhysicalPath,
        string token,
        string keyAuthorization)
    {
        var filePath = ResolveWellKnownChallengePath(sitePhysicalPath, token);
        var challengeDir = Path.GetDirectoryName(filePath)!;
        var wellKnownDir = Path.GetDirectoryName(challengeDir)!;

        string? createdWellKnown = null;
        string? createdChallenge = null;

        if (!Directory.Exists(wellKnownDir))
        {
            Directory.CreateDirectory(wellKnownDir);
            createdWellKnown = wellKnownDir;
        }
        if (!Directory.Exists(challengeDir))
        {
            Directory.CreateDirectory(challengeDir);
            createdChallenge = challengeDir;
        }

        File.WriteAllText(filePath, keyAuthorization, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        return (filePath, createdChallenge, createdWellKnown);
    }

    public static void CleanupHttp01ChallengeFile(string filePath)
    {
        try
        {
            if (File.Exists(filePath))
                File.Delete(filePath);
        }
        catch
        {
            // Non-fatal cleanup.
        }
    }

    public static byte[] BuildCsrDer(IReadOnlyList<string> domains, RSA key)
    {
        var req = new CertificateRequest(
            new X500DistinguishedName($"CN={domains[0]}"),
            key,
            HashAlgorithmName.SHA256,
            RSASignaturePadding.Pkcs1);

        var san = new SubjectAlternativeNameBuilder();
        foreach (var domain in domains)
            san.AddDnsName(domain);
        req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, critical: true));

        return req.CreateSigningRequest();
    }

    public static byte[] BuildPkcs12FromPemChain(string fullChainPem, RSA domainKey, string friendlyName = "", string password = "")
    {
        var collection = new X509Certificate2Collection();
        collection.ImportFromPem(fullChainPem);

        if (collection.Count == 0)
            throw new InvalidOperationException("No certificates were present in the ACME PEM response.");

        var leaf = collection[0];
        using var leafWithKey = leaf.CopyWithPrivateKey(domainKey);
        if (!string.IsNullOrWhiteSpace(friendlyName) && OperatingSystem.IsWindows())
            leafWithKey.FriendlyName = friendlyName.Trim();

        var exportCollection = new X509Certificate2Collection();
        exportCollection.Add(leafWithKey);
        for (var i = 1; i < collection.Count; i++)
            exportCollection.Add(collection[i]);

        try
        {
            return exportCollection.Export(X509ContentType.Pfx, password)
                ?? throw new InvalidOperationException("Failed to export PFX bytes from issued certificate.");
        }
        finally
        {
            foreach (var c in collection)
                c.Dispose();
        }
    }

    private static (string Thumbprint, string Subject, DateTimeOffset NotAfter) InstallPfxToLocalMachine(
        byte[] pfxBytes,
        string password,
        string friendlyName)
    {
        using var persisted = X509CertificateLoader.LoadPkcs12(
            pfxBytes,
            password,
            X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.PersistKeySet | X509KeyStorageFlags.Exportable);

        if (!string.IsNullOrWhiteSpace(friendlyName) && OperatingSystem.IsWindows())
            persisted.FriendlyName = friendlyName.Trim();

        using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
        store.Open(OpenFlags.ReadWrite);
        store.Add(persisted);

        return (persisted.Thumbprint ?? "", persisted.Subject, persisted.NotAfter);
    }

    private async Task<string> GetStringAsync(string url, CancellationToken cancellationToken)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, url);
        using var resp = await _http.SendAsync(req, cancellationToken);
        resp.EnsureSuccessStatusCode();
        return await resp.Content.ReadAsStringAsync(cancellationToken);
    }

    private async Task<string> FetchNonceAsync(string newNonceUrl, CancellationToken cancellationToken)
    {
        using var req = new HttpRequestMessage(HttpMethod.Head, newNonceUrl);
        using var resp = await _http.SendAsync(req, cancellationToken);
        resp.EnsureSuccessStatusCode();
        if (resp.Headers.TryGetValues("Replay-Nonce", out var nonces))
        {
            var val = nonces.FirstOrDefault();
            if (!string.IsNullOrWhiteSpace(val))
                return val;
        }
        throw new InvalidOperationException("ACME server did not return a Replay-Nonce header.");
    }

    private sealed record JwsResponse(bool IsSuccess, int StatusCode, string Body, string? Location, string NextNonce);

    private async Task<JwsResponse> PostJwsAsync(
        string url,
        string payloadJsonOrEmpty,
        ECDsa accountKey,
        ECParameters ecPub,
        string? kid,
        string nonce,
        CancellationToken cancellationToken,
        string? accept = null)
    {
        var protectedJson = BuildProtectedHeaderJson(url, nonce, kid, ecPub);
        var jwsBody = CreateJwsBody(protectedJson, payloadJsonOrEmpty, accountKey);

        using var req = new HttpRequestMessage(HttpMethod.Post, url)
        {
            Content = new StringContent(jwsBody, Encoding.UTF8, "application/jose+json")
        };
        if (!string.IsNullOrWhiteSpace(accept))
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue(accept));

        using var resp = await _http.SendAsync(req, cancellationToken);
        var nextNonce = resp.Headers.TryGetValues("Replay-Nonce", out var nonces)
            ? nonces.FirstOrDefault() ?? nonce
            : nonce;
        var location = resp.Headers.Location?.ToString();
        var body = await resp.Content.ReadAsStringAsync(cancellationToken);

        return new JwsResponse(resp.IsSuccessStatusCode, (int)resp.StatusCode, body, location, nextNonce);
    }

    private async Task<(string NextNonce, string FinalBody)> PollUntilStatusAsync(
        string url,
        ECDsa accountKey,
        ECParameters ecPub,
        string kid,
        string nonce,
        string targetStatus,
        string label,
        CancellationToken cancellationToken)
    {
        for (var attempt = 0; attempt < 25; attempt++)
        {
            await Task.Delay(TimeSpan.FromSeconds(2), cancellationToken);
            var resp = await PostJwsAsync(url, "", accountKey, ecPub, kid, nonce, cancellationToken);
            nonce = resp.NextNonce;
            if (!resp.IsSuccess)
                throw new InvalidOperationException($"{label} status check failed ({resp.StatusCode}): {ExtractAcmeError(resp.Body)}");

            using var doc = JsonDocument.Parse(resp.Body);
            var status = doc.RootElement.TryGetProperty("status", out var st) ? st.GetString() ?? "" : "";
            if (string.Equals(status, targetStatus, StringComparison.OrdinalIgnoreCase))
                return (nonce, resp.Body);
            if (string.Equals(status, "invalid", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException($"{label} failed: {ExtractAcmeError(resp.Body)}");
        }

        return (nonce, "");
    }

    private static string BuildProtectedHeaderJson(string url, string nonce, string? kid, ECParameters ecPub)
    {
        if (!string.IsNullOrWhiteSpace(kid))
        {
            return JsonSerializer.Serialize(new
            {
                alg = "ES256",
                kid,
                nonce,
                url
            });
        }

        return JsonSerializer.Serialize(new
        {
            alg = "ES256",
            jwk = new
            {
                crv = "P-256",
                kty = "EC",
                x = Base64UrlEncode(PadCoordinate(ecPub.Q.X, 32)),
                y = Base64UrlEncode(PadCoordinate(ecPub.Q.Y, 32))
            },
            nonce,
            url
        });
    }

    private static ECDsa LoadOrCreateAccountKey(bool staging, string customDirectoryUrl, Action<string> log)
    {
        try
        {
            var dir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "MicronIISSSLManager");

            string fileName;
            if (!string.IsNullOrWhiteSpace(customDirectoryUrl))
            {
                var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(customDirectoryUrl.Trim().ToLowerInvariant())))[..12];
                fileName = $"acme-custom-{hash}-es256.key";
            }
            else
            {
                fileName = staging ? "acme-staging-es256.key" : "acme-prod-es256.key";
            }

            var path = Path.Combine(dir, fileName);

            if (File.Exists(path))
            {
                var protectedBytes = File.ReadAllBytes(path);
                var pkcs8 = ProtectedData.Unprotect(protectedBytes, null, DataProtectionScope.CurrentUser);
                var ecdsa = ECDsa.Create();
                ecdsa.ImportPkcs8PrivateKey(pkcs8, out _);
                log("Loaded saved ACME account key.");
                return ecdsa;
            }

            var created = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            Directory.CreateDirectory(dir);
            var keyBytes = created.ExportPkcs8PrivateKey();
            var encrypted = ProtectedData.Protect(keyBytes, null, DataProtectionScope.CurrentUser);
            File.WriteAllBytes(path, encrypted);
            log("Created and protected new ACME ES256 account key.");
            return created;
        }
        catch
        {
            log("Using ephemeral ACME ES256 account key for this session.");
            return ECDsa.Create(ECCurve.NamedCurves.nistP256);
        }
    }

    private static byte[] PadCoordinate(byte[]? raw, int length)
    {
        if (raw is null) return new byte[length];
        if (raw.Length == length) return raw;
        if (raw.Length > length) return raw[^length..];
        var padded = new byte[length];
        Buffer.BlockCopy(raw, 0, padded, length - raw.Length, raw.Length);
        return padded;
    }

    private static string ReadRequiredString(JsonElement root, string name)
    {
        if (root.TryGetProperty(name, out var prop) && prop.ValueKind == JsonValueKind.String && prop.GetString() is { Length: > 0 } val)
            return val;
        throw new InvalidOperationException($"ACME response missing expected field '{name}'.");
    }

    private static string ExtractAcmeError(string body)
    {
        if (string.IsNullOrWhiteSpace(body))
            return "Empty response from ACME server.";
        try
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.TryGetProperty("error", out var nested) &&
                nested.TryGetProperty("detail", out var nd) &&
                nd.GetString() is { Length: > 0 } nestedDetail)
                return nestedDetail;
            if (doc.RootElement.TryGetProperty("detail", out var d) &&
                d.GetString() is { Length: > 0 } detail)
                return detail;
        }
        catch
        {
            // Return trimmed raw response snippet if not JSON.
        }
        return body.Length > 240 ? body[..240] + "…" : body;
    }

    private static AcmeOrderResult Fail(string error, IReadOnlyList<string> logs) =>
        new(false, error, "", "", default, Array.Empty<string>(), "", logs);

    public static string DefaultManagedRegistryPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "MICRON",
        "IIS-SSL-Manager",
        "acme-managed.json");

    public static IReadOnlyList<AcmeManagedEntry> LoadManagedEntries(string? registryPath = null)
    {
        var path = registryPath ?? DefaultManagedRegistryPath;
        if (!File.Exists(path))
            return Array.Empty<AcmeManagedEntry>();

        try
        {
            var json = File.ReadAllText(path);
            return JsonSerializer.Deserialize<List<AcmeManagedEntry>>(json) ?? [];
        }
        catch
        {
            return Array.Empty<AcmeManagedEntry>();
        }
    }

    public static void SaveManagedEntry(AcmeManagedEntry entry, string? registryPath = null)
    {
        var path = registryPath ?? DefaultManagedRegistryPath;
        var list = LoadManagedEntries(path).ToList();
        var keyDomains = string.Join(",", entry.Domains.Select(d => d.Trim().ToLowerInvariant()).OrderBy(d => d, StringComparer.Ordinal));

        list.RemoveAll(existing =>
            (entry.BindingInformation.Length > 0 &&
             existing.SiteId == entry.SiteId &&
             string.Equals(existing.BindingInformation, entry.BindingInformation, StringComparison.OrdinalIgnoreCase)) ||
            string.Equals(
                string.Join(",", existing.Domains.Select(d => d.Trim().ToLowerInvariant()).OrderBy(d => d, StringComparer.Ordinal)),
                keyDomains,
                StringComparison.OrdinalIgnoreCase));

        list.Add(entry);
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrWhiteSpace(dir))
            Directory.CreateDirectory(dir);
        File.WriteAllText(path, JsonSerializer.Serialize(list, JsonIndented));
    }

    public static bool IsRenewalDue(
        AcmeManagedEntry entry,
        IReadOnlyList<BindingRecord> currentBindings,
        int windowDays,
        DateTimeOffset utcNow)
    {
        if (entry.ExpiresUtc <= utcNow.AddDays(Math.Max(1, windowDays)))
            return true;

        var bound = currentBindings.FirstOrDefault(b =>
            b.SiteId == entry.SiteId &&
            string.Equals(b.BindingInformation, entry.BindingInformation, StringComparison.OrdinalIgnoreCase));

        if (bound is null)
            return false;

        if (!string.Equals(IisService.Normalize(bound.CertificateThumbprint), IisService.Normalize(entry.LastThumbprint), StringComparison.OrdinalIgnoreCase))
            return false;

        return bound.CertificateStatus.StartsWith("Expired", StringComparison.OrdinalIgnoreCase) ||
               bound.CertificateStatus.StartsWith("Expires within", StringComparison.OrdinalIgnoreCase);
    }

    public static async Task<AcmeBatchRenewResult> RenewDueEntriesAsync(
        IisService iis,
        BackupService backup,
        IReadOnlyList<BindingRecord> currentBindings,
        int renewalWindowDays,
        Action<string>? log = null,
        string? registryPath = null,
        CancellationToken cancellationToken = default)
    {
        var entries = LoadManagedEntries(registryPath);
        if (entries.Count == 0)
            return new AcmeBatchRenewResult(0, 0, 0, Array.Empty<string>());

        var now = DateTimeOffset.UtcNow;
        var messages = new List<string>();
        var renewed = 0;
        var failed = 0;
        var checkedCount = 0;

        foreach (var entry in entries)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!IsRenewalDue(entry, currentBindings, renewalWindowDays, now))
                continue;

            checkedCount++;
            var targetLabel = entry.Domains.Count > 0 ? entry.Domains[0] : entry.SiteName;
            log?.Invoke($"Renewing ACME certificate for {targetLabel}…");

            var worker = new AcmeClientService();
            var dnsToken = "";
            if (entry.UseDns01)
            {
                if (entry.DnsProviderKind == AcmeDnsProviderKind.Manual || string.IsNullOrWhiteSpace(entry.DnsConfigTarget))
                {
                    messages.Add($"Skipped {targetLabel}: Manual DNS-01 entries require interactive DNS TXT updates.");
                    continue;
                }
                dnsToken = AcmeDnsProviderService.LoadProtectedSecret(entry.DnsSecretId) ?? "";
            }

            var result = await worker.IssueAndInstallAsync(
                new AcmeOrderRequest(
                    entry.Domains,
                    entry.SitePhysicalPath,
                    entry.Email,
                    entry.UseStaging,
                    CustomDirectoryUrl: entry.CustomDirectoryUrl,
                    EabKeyId: entry.EabKeyId,
                    UseDns01: entry.UseDns01,
                    DnsProviderKind: entry.DnsProviderKind,
                    DnsConfigTarget: entry.DnsConfigTarget,
                    DnsApiToken: dnsToken),
                onProgress: null,
                cancellationToken);

            if (!result.Ok)
            {
                failed++;
                var errMsg = $"FAILED renewing {targetLabel}: {result.Error}";
                messages.Add(errMsg);
                ChangeJournalService.Record("ACME auto-renewal", targetLabel, result.Error, "Automated CLI renewal failed", false);
                continue;
            }

            var targetBinding = currentBindings.FirstOrDefault(b =>
                b.SiteId == entry.SiteId &&
                string.Equals(b.BindingInformation, entry.BindingInformation, StringComparison.OrdinalIgnoreCase));

            var boundNote = "Installed to LocalMachine\\My.";
            if (targetBinding is not null)
            {
                if ((targetBinding.SslFlags & 2) != 0 && result.IssuedPfxBytes is { Length: > 0 })
                {
                    var ccsRes = DeployPfxToCcsBinding(targetBinding, result.IssuedPfxBytes, entry.Domains, backup);
                    boundNote = ccsRes.Ok ? ccsRes.Detail : $"CCS warning: {ccsRes.Error}";
                }
                else if ((targetBinding.SslFlags & 2) == 0)
                {
                    iis.AssignCertificate(targetBinding, result.Thumbprint, "My", backup);
                    boundNote = $"Bound to '{targetBinding.SiteName}' ({targetBinding.BindingInformation}).";
                }
            }

            var updated = entry with
            {
                LastThumbprint = result.Thumbprint,
                ExpiresUtc = result.NotAfter.ToUniversalTime(),
                LastRenewedUtc = DateTimeOffset.UtcNow
            };
            SaveManagedEntry(updated, registryPath);

            renewed++;
            var okMsg = $"Renewed {targetLabel} -> {result.Thumbprint} (expires {result.NotAfter:yyyy-MM-dd}). {boundNote}";
            messages.Add(okMsg);
            ChangeJournalService.Record("ACME auto-renewal", targetLabel, okMsg, $"Expires {result.NotAfter:yyyy-MM-dd}", true);
        }

        return new AcmeBatchRenewResult(checkedCount, renewed, failed, messages);
    }

    public static string ComputeDns01TxtValue(string token, ECParameters ecPublic)
    {
        var keyAuth = ComputeHttp01KeyAuthorization(token, ecPublic);
        var digest = SHA256.HashData(Encoding.UTF8.GetBytes(keyAuth));
        return Base64UrlEncode(digest);
    }

    public static object CreateEabJwsObject(string newAccountUrl, string eabKeyId, string eabHmacKeyBase64Url, ECParameters ecPublic)
    {
        var hmacBytes = DecodeBase64UrlOrStandard(eabHmacKeyBase64Url);
        var headerJson = JsonSerializer.Serialize(new
        {
            alg = "HS256",
            kid = eabKeyId.Trim(),
            url = newAccountUrl
        });
        var payloadJson = JsonSerializer.Serialize(new
        {
            crv = "P-256",
            kty = "EC",
            x = Base64UrlEncode(PadCoordinate(ecPublic.Q.X, 32)),
            y = Base64UrlEncode(PadCoordinate(ecPublic.Q.Y, 32))
        });

        var protectedB64 = Base64UrlEncode(Encoding.UTF8.GetBytes(headerJson));
        var payloadB64 = Base64UrlEncode(Encoding.UTF8.GetBytes(payloadJson));
        var signingInput = Encoding.ASCII.GetBytes($"{protectedB64}.{payloadB64}");

        using var hmac = new HMACSHA256(hmacBytes);
        var sig = hmac.ComputeHash(signingInput);
        return new Dictionary<string, string>
        {
            ["protected"] = protectedB64,
            ["payload"] = payloadB64,
            ["signature"] = Base64UrlEncode(sig)
        };
    }

    public static bool RemoveManagedEntry(AcmeManagedEntry entry, string? registryPath = null)
    {
        var path = registryPath ?? DefaultManagedRegistryPath;
        var list = LoadManagedEntries(path).ToList();
        var keyDomains = string.Join(",", entry.Domains.Select(d => d.Trim().ToLowerInvariant()).OrderBy(d => d, StringComparer.Ordinal));
        var removed = list.RemoveAll(existing =>
            (entry.BindingInformation.Length > 0 &&
             existing.SiteId == entry.SiteId &&
             string.Equals(existing.BindingInformation, entry.BindingInformation, StringComparison.OrdinalIgnoreCase)) ||
            string.Equals(
                string.Join(",", existing.Domains.Select(d => d.Trim().ToLowerInvariant()).OrderBy(d => d, StringComparer.Ordinal)),
                keyDomains,
                StringComparison.OrdinalIgnoreCase));

        if (removed == 0)
            return false;

        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrWhiteSpace(dir))
            Directory.CreateDirectory(dir);
        File.WriteAllText(path, JsonSerializer.Serialize(list, JsonIndented));
        return true;
    }

    public static async Task<(bool Ok, string Detail)> TestPort80ChallengeAsync(
        string sitePhysicalPath,
        string hostName,
        CancellationToken cancellationToken = default)
    {
        var cleanHost = (hostName ?? "").Trim().TrimStart('*').TrimStart('.');
        if (cleanHost.Length == 0)
            return (false, "Enter a DNS hostname first so HTTP port 80 can be tested.");

        var token = $"micron-check-{Guid.NewGuid():N}";
        var expectedBody = $"ok-{token}";
        (string FilePath, string? CreatedChallengeDir, string? CreatedWellKnownDir)? written = null;

        try
        {
            written = WriteHttp01ChallengeFile(sitePhysicalPath, token, expectedBody);
            using var handler = new HttpClientHandler { AllowAutoRedirect = false };
            using var client = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(8) };

            var url = $"http://{cleanHost}/.well-known/acme-challenge/{token}";
            using var resp = await client.GetAsync(url, cancellationToken);
            if ((int)resp.StatusCode is >= 300 and < 400)
            {
                var location = resp.Headers.Location?.ToString() ?? "";
                return (false,
                    $"Port 80 returned redirect {(int)resp.StatusCode} -> {location}. " +
                    "Enable 'Keep /.well-known/acme-challenge/ on HTTP' in HTTP Coverage / HSTS settings so HTTP-01 works.");
            }

            if (!resp.IsSuccessStatusCode)
                return (false, $"HTTP GET {url} returned status {(int)resp.StatusCode} ({resp.ReasonPhrase}).");

            var body = (await resp.Content.ReadAsStringAsync(cancellationToken)).Trim();
            return string.Equals(body, expectedBody, StringComparison.Ordinal)
                ? (true, $"OK: {url} returned HTTP 200 with exact challenge content.")
                : (false, $"HTTP GET {url} returned HTTP 200, but body did not match expected probe content.");
        }
        catch (Exception ex)
        {
            return (false, $"Could not reach http://{cleanHost}/.well-known/acme-challenge/: {ex.Message}");
        }
        finally
        {
            if (written is { } w)
            {
                CleanupHttp01ChallengeFile(w.FilePath);
                try
                {
                    if (w.CreatedChallengeDir is not null && Directory.Exists(w.CreatedChallengeDir) && Directory.GetFileSystemEntries(w.CreatedChallengeDir).Length == 0)
                        Directory.Delete(w.CreatedChallengeDir, false);
                    if (w.CreatedWellKnownDir is not null && Directory.Exists(w.CreatedWellKnownDir) && Directory.GetFileSystemEntries(w.CreatedWellKnownDir).Length == 0)
                        Directory.Delete(w.CreatedWellKnownDir, false);
                }
                catch
                {
                    // Best effort cleanup.
                }
            }
        }
    }

    public static (bool Found, string Thumbprint, DateTime NotAfter) FindExistingValidMachineCert(
        IReadOnlyList<string> domains,
        int minValidDays = 14)
    {
        if (domains.Count == 0)
            return (false, "", default);

        try
        {
            var cutoff = DateTime.Now.AddDays(minValidDays);
            using var store = new X509Store(StoreName.My, StoreLocation.LocalMachine);
            store.Open(OpenFlags.ReadOnly);
            var match = store.Certificates
                .Cast<X509Certificate2>()
                .Where(c => c.HasPrivateKey && c.NotBefore <= DateTime.Now && c.NotAfter > cutoff)
                .OrderByDescending(c => c.NotAfter)
                .FirstOrDefault(c => domains.All(d => CertificateService.CoversHost(c, d)));

            return match is not null
                ? (true, match.Thumbprint ?? "", match.NotAfter)
                : (false, "", default);
        }
        catch
        {
            return (false, "", default);
        }
    }

    public static (bool Ok, string Error, string Detail) DeployPfxToCcsBinding(
        BindingRecord binding,
        byte[] pfxBytes,
        IReadOnlyList<string> domains,
        BackupService backup)
    {
        var host = !string.IsNullOrWhiteSpace(binding.HostName)
            ? binding.HostName.Trim()
            : domains.Count > 0 ? domains[0] : "";
        if (host.Length == 0)
            return (false, "Cannot save CCS file because this binding has no hostname.", "");

        var ccs = new CcsService().ReadState();
        if (ccs.StorePath.Length == 0)
            return (false, "Central Certificate Store folder path is not configured.", "");

        using var storePassword = ccs.HasPrivateKeyPassword ? CcsNativeStore.TryReadPrivateKeyPassword() : null;
        var plainPwd = storePassword is null ? "" : PfxFile.Reveal(storePassword);
        byte[] bytesToWrite = pfxBytes;
        if (!string.IsNullOrEmpty(plainPwd))
        {
            var col = X509CertificateLoader.LoadPkcs12Collection(pfxBytes, "", X509KeyStorageFlags.Exportable | X509KeyStorageFlags.EphemeralKeySet);
            try
            {
                bytesToWrite = col.Export(X509ContentType.Pfx, plainPwd) ?? pfxBytes;
            }
            finally
            {
                foreach (var c in col) c.Dispose();
            }
        }

        var tempFile = Path.Combine(Path.GetTempPath(), $"micron-ccs-acme-{Guid.NewGuid():N}.pfx");
        try
        {
            File.WriteAllBytes(tempFile, bytesToWrite);
            var ccsFiles = new CcsFileService(backup);
            var preview = ccsFiles.Inspect(tempFile, host, ccs.StorePath, storePassword, allowReplace: true);
            if (!preview.Ok)
                return (false, preview.Error, "");

            var applied = ccsFiles.Apply(preview);
            return applied.Ok
                ? (true, "", $"Updated CCS file '{preview.FileName}' in {ccs.StorePath}.")
                : (false, applied.Error, "");
        }
        finally
        {
            try { if (File.Exists(tempFile)) File.Delete(tempFile); } catch { }
        }
    }

    public static string GetAccountKeyPath(bool staging, string customDirectoryUrl = "")
    {
        var dir = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "MicronIISSSLManager");
        string fileName;
        if (!string.IsNullOrWhiteSpace(customDirectoryUrl))
        {
            var hash = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(customDirectoryUrl.Trim().ToLowerInvariant())))[..12];
            fileName = $"acme-custom-{hash}-es256.key";
        }
        else
        {
            fileName = staging ? "acme-staging-es256.key" : "acme-prod-es256.key";
        }
        return Path.Combine(dir, fileName);
    }

    public static bool ResetAccountKey(bool staging, string customDirectoryUrl = "")
    {
        var path = GetAccountKeyPath(staging, customDirectoryUrl);
        if (!File.Exists(path)) return false;
        File.Delete(path);
        return true;
    }

    public static int UpdateManagedEmail(string newEmail, string? registryPath = null)
    {
        var path = registryPath ?? DefaultManagedRegistryPath;
        var list = LoadManagedEntries(path);
        if (list.Count == 0) return 0;
        var updated = list.Select(e => e with { Email = newEmail.Trim() }).ToList();
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrWhiteSpace(dir))
            Directory.CreateDirectory(dir);
        File.WriteAllText(path, JsonSerializer.Serialize(updated, JsonIndented));
        return updated.Count;
    }

    private static byte[] DecodeBase64UrlOrStandard(string input)
    {
        var normalized = input.Trim().Replace('-', '+').Replace('_', '/');
        var pad = (4 - normalized.Length % 4) % 4;
        if (pad > 0)
            normalized += new string('=', pad);
        return Convert.FromBase64String(normalized);
    }
}
