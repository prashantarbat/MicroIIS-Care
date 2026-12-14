using Xunit;

namespace MicronIISSSLManager.LabTests;

/// <summary>
/// Runs only when the machine is a real IIS lab runner. The workflow sets MICRON_IIS_LAB=1.
/// A normal developer machine or the hosted CI build never runs these tests.
/// </summary>
public sealed class IisLabFactAttribute : FactAttribute
{
    public IisLabFactAttribute()
    {
        if (!string.Equals(Environment.GetEnvironmentVariable("MICRON_IIS_LAB"), "1", StringComparison.Ordinal))
            Skip = "IIS lab test. Set MICRON_IIS_LAB=1 on a Windows runner with IIS, URL Rewrite and administrator rights.";
    }
}
