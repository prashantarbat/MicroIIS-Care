using System.Globalization;
using Microsoft.Win32;

namespace MicronIISSSLManager.Models;

/// <summary>
/// One SCHANNEL registry value that a hardening profile sets. The target is held as an object so
/// a DWORD stays an integer and a string value stays text.
/// </summary>
public sealed record TlsHardeningChange(
    string Path,
    string Name,
    object TargetValue,
    RegistryValueKind Kind,
    string Label)
{
    public string TargetText => Kind == RegistryValueKind.DWord
        ? DwordText(Name, Convert.ToInt32(TargetValue, CultureInfo.InvariantCulture))
        : TargetValue.ToString() ?? "";

    /// <summary>
    /// A DWORD reads by its value name. "DisabledByDefault = 0" means not disabled, not "disabled".
    /// </summary>
    public static string DwordText(string name, int value) => name == "DisabledByDefault"
        ? value == 1 ? "1 (disabled by default)" : "0 (not disabled by default)"
        : value == 1 ? "1 (enabled)" : "0 (disabled)";
}
