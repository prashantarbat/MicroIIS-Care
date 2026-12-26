namespace MicronIISSSLManager.Services;

public sealed record CcsProbeResult(
    bool Ok,
    string Error,
    IReadOnlyDictionary<string, string> Values);

/// <summary>
/// Reads the IIS Central Certificate Store (CCS) state directly from IIS feature registration and the
/// 64-bit <c>HKLM\SOFTWARE\Microsoft\IIS\CentralCertProvider</c> registry key without launching
/// <c>powershell.exe</c>.
///
/// Read-only: masks any password-shaped entries so secrets never enter the state model.
/// </summary>
public static class CcsCommandProbe
{
    private static readonly IReadOnlyDictionary<string, string> Empty =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

    public static CcsProbeResult Query() => FromSnapshot(new CcsNativeStore().ReadSnapshot());

    internal static CcsProbeResult FromSnapshot(CcsNativeSnapshot snapshot)
    {
        if (!snapshot.IisConfigured)
            return new CcsProbeResult(false, "IIS configuration directory was not found.", Empty);

        if (!snapshot.FeatureInstalled)
            return new CcsProbeResult(false, "IIS Central Certificate Store (Web-CertProvider) is not installed on this server.", Empty);

        if (!snapshot.KeyExists)
        {
            return FromProperties(new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                ["Enabled"] = bool.FalseString
            });
        }

        if (!snapshot.Values.ContainsKey("Enabled"))
            return new CcsProbeResult(false, $@"HKLM\{CcsNativeStore.CcsRegistryPath} is missing the Enabled value.", Empty);

        return FromProperties(snapshot.Values);
    }

    /// <summary>
    /// Maps provider properties. Anything whose name looks like a password is replaced by a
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
