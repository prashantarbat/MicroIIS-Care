namespace MicronIISSSLManager.Models;

/// <summary>
/// Result of reading HTTP.sys SSL mappings, including any parsing caveats so the
/// UI can state what was and was not discovered.
/// </summary>
public sealed class HttpSysSslDiscovery
{
    public IReadOnlyList<HttpSysSslMapping> Mappings { get; init; } = Array.Empty<HttpSysSslMapping>();

    public string Source { get; init; } = "netsh http show sslcert";

    public string Error { get; init; } = "";

    public IReadOnlyList<string> Warnings { get; init; } = Array.Empty<string>();

    public bool Succeeded => Error.Length == 0;
}
