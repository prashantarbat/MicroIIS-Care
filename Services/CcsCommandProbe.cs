namespace MicronIISSSLManager.Services;

public sealed record CcsProbeResult(
    bool Ok,
    string Error,
    IReadOnlyDictionary<string, string> Values);

/// <summary>
/// Asks IIS itself for the central certificate store state with <c>Get-IISCentralCertProvider</c>.
///
/// The CCS registry key is only a hint: its value names are not a documented contract, so a missing
/// key proves nothing and a present key does not prove the feature is enabled. This probe is what
/// turns a guess into a confirmed state, and its failure produces an explicitly unconfirmed state.
///
/// Read-only: the cmdlet only reads configuration, and it runs in Windows PowerShell through
/// <see cref="IisPowerShell"/>, which returns the provider's properties as name/value pairs.
/// </summary>
public static class CcsCommandProbe
{
    private static readonly IReadOnlyDictionary<string, string> Empty =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

    public static CcsProbeResult Query()
    {
        var result = IisPowerShell.Invoke("Get-IISCentralCertProvider", null, null, TimeSpan.FromSeconds(15));
        if (!result.Ok)
            return new CcsProbeResult(false, result.Error, Empty);

        if (result.Values.Count == 0)
            return new CcsProbeResult(false, "Get-IISCentralCertProvider returned nothing", Empty);

        // The real property names are whatever the cmdlet exposes, so they are read from the answer
        // rather than assumed. The child masks SecureString properties; FromProperties masks by name
        // as well, so nothing password-shaped reaches the state model.
        return FromProperties(result.Values);
    }

    /// <summary>
    /// Maps the cmdlet's properties. Anything whose name looks like a password is replaced by a
    /// marker, so no secret from the provider ever enters the state model.
    /// </summary>
    public static CcsProbeResult FromProperties(IEnumerable<KeyValuePair<string, string>> properties)
    {
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        foreach (var property in properties)
        {
            values[property.Key] = property.Key.Contains("pass", StringComparison.OrdinalIgnoreCase)
                ? "configured"
                : property.Value;
        }

        return new CcsProbeResult(true, "", values);
    }
}
