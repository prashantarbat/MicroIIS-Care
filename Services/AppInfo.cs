using System.Reflection;

namespace MicronIISSSLManager.Services;

/// <summary>
/// Product version, read from the assembly so window titles and help text cannot drift from the
/// build. Change the version in the project file, not in the text.
/// </summary>
public static class AppInfo
{
    /// <summary>Three-part version, for example "1.3.0".</summary>
    public static string Version { get; } =
        typeof(AppInfo).Assembly.GetName().Version?.ToString(3) ?? "0.0.0";

    /// <summary>Short series label, for example "V1.3".</summary>
    public static string Series { get; } = "V" + string.Join(".", Version.Split('.').Take(2));
}
