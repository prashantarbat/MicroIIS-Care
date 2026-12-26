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
    string FriendlyName = "");

public sealed record AcmeOrderResult(
    bool Ok,
    string Error,
    string Thumbprint,
    string Subject,
    DateTimeOffset NotAfter,
    IReadOnlyList<string> Domains,
    string OrderUrl,
    IReadOnlyList<string> LogLines);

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
    DateTimeOffset LastRenewedUtc);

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
            var client = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
            client.DefaultRequestHeaders.UserAgent.ParseAdd("MICRO-ISS-Manager/0.1.0");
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
                return Fail($"Wildcard domain '{d}' cannot use HTTP-01 validation; enter exact host names.", logs);
            if (!SafeDnsHostRegex().IsMatch(d) || !d.Contains('.', StringComparison.Ordinal))
                return Fail($"'{d}' is not a valid public DNS hostname for ACME HTTP-01.", logs);
        }

        var siteRoot = Environment.ExpandEnvironmentVariables((request.SitePhysicalPath ?? "").Trim());
        if (siteRoot.Length == 0 || !Directory.Exists(siteRoot))
            return Fail($"The IIS website folder was not found on disk: {siteRoot}", logs);

        var directoryUrl = request.UseStaging ? LetsEncryptStagingDirectory : LetsEncryptProductionDirectory;
        var createdChallengeFiles = new List<string>();
        var createdDirectories = new List<string>();

        try
        {
            Log($"Connecting to {(request.UseStaging ? "Let's Encrypt Staging" : "Let's Encrypt Production")} directory...");
            var directoryJson = await GetStringAsync(directoryUrl, cancellationToken);
            using var dirDoc = JsonDocument.Parse(directoryJson);
            var root = dirDoc.RootElement;

            var newNonceUrl = ReadRequiredString(root, "newNonce");
            var newAccountUrl = ReadRequiredString(root, "newAccount");
            var newOrderUrl = ReadRequiredString(root, "newOrder");

            var nonce = await FetchNonceAsync(newNonceUrl, cancellationToken);
            using var accountKey = LoadOrCreateAccountKey(request.UseStaging, Log);
            var ecPub = accountKey.ExportParameters(includePrivateParameters: false);

            Log("Registering or loading ACME account...");
            var accountPayloadObj = string.IsNullOrWhiteSpace(request.Email)
                ? new Dictionary<string, object> { ["termsOfServiceAgreed"] = true }
                : new Dictionary<string, object>
                {
                    ["termsOfServiceAgreed"] = true,
                    ["contact"] = new[] { $"mailto:{request.Email.Trim()}" }
                };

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

                string? challengeUrl = null;
                string? token = null;
                if (authDoc.RootElement.TryGetProperty("challenges", out var chArr) &&
                    chArr.ValueKind == JsonValueKind.Array)
                {
                    foreach (var ch in chArr.EnumerateArray())
                    {
                        var type = ch.TryGetProperty("type", out var tEl) ? tEl.GetString() : "";
                        if (!string.Equals(type, "http-01", StringComparison.OrdinalIgnoreCase))
                            continue;
                        challengeUrl = ch.TryGetProperty("url", out var uEl) ? uEl.GetString() : null;
                        token = ch.TryGetProperty("token", out var tokEl) ? tokEl.GetString() : null;
                        break;
                    }
                }

                if (string.IsNullOrWhiteSpace(challengeUrl) || string.IsNullOrWhiteSpace(token))
                    return Fail($"ACME server did not offer an http-01 challenge for '{idValue}'.", logs);

                var keyAuth = ComputeHttp01KeyAuthorization(token, ecPub);
                var writeResult = WriteHttp01ChallengeFile(siteRoot, token, keyAuth);
                createdChallengeFiles.Add(writeResult.ChallengeFilePath);
                if (writeResult.CreatedChallengeDir is not null)
                    createdDirectories.Add(writeResult.CreatedChallengeDir);
                if (writeResult.CreatedWellKnownDir is not null)
                    createdDirectories.Add(writeResult.CreatedWellKnownDir);

                Log($"Placed HTTP-01 challenge file for '{idValue}' at .well-known\\acme-challenge\\{token}");

                var trigResp = await PostJwsAsync(challengeUrl, "{}", accountKey, ecPub, kid, nonce, cancellationToken);
                nonce = trigResp.NextNonce;
                if (!trigResp.IsSuccess)
                    return Fail($"Failed to start HTTP-01 verification for '{idValue}': {ExtractAcmeError(trigResp.Body)}", logs);

                Log($"Waiting for Let's Encrypt to verify '{idValue}' on port 80...");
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
                logs);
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

    private static ECDsa LoadOrCreateAccountKey(bool staging, Action<string> log)
    {
        try
        {
            var dir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "MicronIISSSLManager");
            var path = Path.Combine(dir, staging ? "acme-staging-es256.key" : "acme-prod-es256.key");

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
            var result = await worker.IssueAndInstallAsync(
                new AcmeOrderRequest(entry.Domains, entry.SitePhysicalPath, entry.Email, entry.UseStaging),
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
            if (targetBinding is not null && (targetBinding.SslFlags & 2) == 0)
            {
                iis.AssignCertificate(targetBinding, result.Thumbprint, "My", backup);
                boundNote = $"Bound to '{targetBinding.SiteName}' ({targetBinding.BindingInformation}).";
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
}
