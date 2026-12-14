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
        ? Convert.ToInt32(TargetValue, CultureInfo.InvariantCulture) == 1 ? "1 (enabled)" : "0 (disabled)"
        : TargetValue.ToString() ?? "";
}
