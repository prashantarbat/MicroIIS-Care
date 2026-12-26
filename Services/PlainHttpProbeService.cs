using System.Net;
using System.Net.Http;

namespace MicronIISSSLManager.Services;

/// <summary>
/// Live check of one plain HTTP endpoint: does it redirect to HTTPS, serve content, or refuse?
/// A redirect to HTTPS means the endpoint is not exposing the site, so the finding can be read
/// with that fact in hand instead of on the binding inventory alone.
/// </summary>
public static class PlainHttpProbeService
{
    private static readonly HttpClient Client = CreateClient();

    private static HttpClient CreateClient()
    {
        var handler = new HttpClientHandler { AllowAutoRedirect = false };
        return new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(8) };
    }

    public static async Task<string> CheckAsync(string endpoint, CancellationToken cancellationToken = default)
    {
        try
        {
            var host = Uri.TryCreate(endpoint, UriKind.Absolute, out var requestUri) ? requestUri.Host : "";

            using var head = new HttpRequestMessage(HttpMethod.Head, endpoint);
            head.Headers.UserAgent.ParseAdd($"MICRO-ISS-Manager/{AppInfo.Version}");
            using var response = await Client.SendAsync(head, HttpCompletionOption.ResponseHeadersRead, cancellationToken);

            if (response.StatusCode is HttpStatusCode.MethodNotAllowed or HttpStatusCode.NotImplemented)
            {
                using var get = new HttpRequestMessage(HttpMethod.Get, endpoint);
                get.Headers.UserAgent.ParseAdd($"MICRO-ISS-Manager/{AppInfo.Version}");
                using var getResponse = await Client.SendAsync(get, HttpCompletionOption.ResponseHeadersRead, cancellationToken);
                return Classify((int)getResponse.StatusCode, getResponse.Headers.Location?.ToString() ?? "", host);
            }

            return Classify((int)response.StatusCode, response.Headers.Location?.ToString() ?? "", host);
        }
        catch (TaskCanceledException)
        {
            return "No answer (timed out)";
        }
        catch (Exception ex)
        {
            return $"No answer ({ex.GetType().Name})";
        }
    }

    /// <summary>
    /// Names what the endpoint did. A redirect is only treated as safe when it stays on the same
    /// host, so a redirect to an unrelated site cannot hide a plain HTTP endpoint.
    /// </summary>
    public static string Classify(int status, string location, string requestedHost = "")
    {
        var toHttps = location.StartsWith("https://", StringComparison.OrdinalIgnoreCase);
        var isRedirect = status is 301 or 302 or 303 or 307 or 308;

        if (isRedirect)
        {
            var targetHost = Uri.TryCreate(location, UriKind.Absolute, out var targetUri) ? targetUri.Host : "";
            var sameHost = requestedHost.Length == 0 || targetHost.Length == 0 ||
                           targetHost.Equals(requestedHost, StringComparison.OrdinalIgnoreCase);

            if (!sameHost)
                return $"Redirects to another host ({status})";

            return toHttps ? $"Redirects to HTTPS ({status})" : $"Redirects to plain HTTP ({status})";
        }

        if (status is >= 200 and < 300)
            return "Serves plain HTTP";
        if (status is 401 or 403)
            return "Serves plain HTTP (sign-in required)";
        if (status == 404)
            return "Answers 404 (no page)";

        return $"Answers {status}";
    }
}
