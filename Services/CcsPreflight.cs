using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

/// <summary>
/// Checks that can be made before touching the CCS configuration, and the text that tells the operator
/// exactly which bindings a disable would stop serving. No IIS call and no file write happens here.
/// </summary>
public static class CcsPreflight
{
    public static IReadOnlyList<string> ValidateStorePath(string? storePath)
    {
        var errors = new List<string>();
        var path = (storePath ?? "").Trim();

        if (path.Length == 0)
        {
            errors.Add("Enter the folder IIS should read certificates from.");
            return errors;
        }

        if (!Path.IsPathFullyQualified(path))
        {
            errors.Add($"'{path}' is not a full path. Use a local path such as D:\\Certs or a UNC share such as \\\\server\\certs.");
            return errors;
        }

        // A UNC share cannot be verified locally with confidence; the state reader reports it after
        // the change, and the operator is warned that it is shared.
        if (path.StartsWith(@"\\", StringComparison.Ordinal))
            return errors;

        try
        {
            if (File.Exists(path))
            {
                errors.Add($"'{path}' is a file, not a folder.");
                return errors;
            }

            if (!Directory.Exists(path))
                errors.Add($"'{path}' does not exist. Create the folder first and grant IIS_IUSRS read access.");
        }
        catch (Exception ex)
        {
            errors.Add($"The folder could not be checked: {ex.Message}");
        }

        return errors;
    }

    public static string DescribeDisableImpact(IReadOnlyList<CcsBindingResolution> rows)
    {
        if (rows.Count == 0)
            return "No IIS binding currently uses the central certificate store, so disabling it changes no site.";

        var lines = rows.Select(row =>
            $"  • {row.SiteName}  {row.BindingInformation}  expects {row.ExpectedFile}");

        return $"Disabling the central certificate store stops {rows.Count} CCS binding(s) from being served " +
               "immediately. Bindings are not modified, so re-enabling restores service without a rebind:" +
               Environment.NewLine + string.Join(Environment.NewLine, lines);
    }
}
