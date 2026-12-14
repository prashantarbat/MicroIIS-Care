using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Xml;
using System.Xml.Linq;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

/// <summary>
/// Adds an HSTS response header and a permanent HTTP-to-HTTPS redirect to one site's web.config.
/// The file is backed up first, the backup is read back and hashed, and the written file is read
/// back again before the change is reported as done. Nothing here needs IIS, so the tests run on
/// plain folders.
/// </summary>
public sealed class HttpsPolicyService
{
    public const string HstsHeaderName = "Strict-Transport-Security";
    public const string HstsValue = "max-age=31536000";
    public const string RedirectRuleName = "MICRON redirect HTTP to HTTPS";
    public const string RedirectUrl = "https://{HTTP_HOST}/{R:1}";

    private static readonly JsonSerializerOptions RecordOptions = new() { WriteIndented = true };
    private static readonly UTF8Encoding Utf8NoBom = new(false);

    /// <summary>Reads and validates a site's web.config and builds the text that would be written.</summary>
    public HttpsPolicyPreview Inspect(string siteName, string wwwRoot, HttpsPolicyOptions options)
    {
        if (string.IsNullOrWhiteSpace(wwwRoot))
            return Fail(siteName, "", "The site root folder is unknown. Refresh IIS, or add the binding in IIS Manager first.");

        var root = Environment.ExpandEnvironmentVariables(wwwRoot.Trim());
        if (!Directory.Exists(root))
            return Fail(siteName, Path.Combine(root, "web.config"), $"The site root folder does not exist: {root}");

        var path = Path.Combine(root, "web.config");
        if (!options.Any)
            return Fail(siteName, path, "Select at least one change: HSTS, the HTTPS redirect, or both.");

        string original = "";
        var fileExists = File.Exists(path);
        if (fileExists)
        {
            try
            {
                original = File.ReadAllText(path);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return Fail(siteName, path, $"Could not read web.config: {ex.Message}");
            }
        }

        XDocument document;
        try
        {
            document = original.Length == 0 ? NewDocument() : XDocument.Parse(original);
        }
        catch (XmlException ex)
        {
            return Fail(siteName, path, $"web.config is not valid XML: {ex.Message}");
        }

        if (document.Root is null || document.Root.Name != "configuration")
            return Fail(siteName, path, "web.config has no configuration root element.");

        var hasHsts = HasHsts(document);
        var hasRedirect = HasRedirect(document);
        var updated = Build(document, options);

        return new HttpsPolicyPreview(
            true,
            "",
            siteName,
            path,
            fileExists,
            hasHsts,
            hasRedirect,
            original,
            updated,
            Describe(path, fileExists, hasHsts, hasRedirect, options));
    }

    /// <summary>
    /// Copies the current file to the backup folder, reads the copy back, then writes the new text.
    /// The write goes to a temporary name and is moved over the target. A failed read-back after the
    /// write puts the original bytes back and reports the error.
    /// </summary>
    public HttpsPolicyResult Apply(HttpsPolicyPreview preview, HttpsPolicyOptions options, string backupFolder)
    {
        if (!preview.Ok)
            return new HttpsPolicyResult(false, preview.Error, "", null);

        var target = preview.WebConfigPath;
        byte[]? original = preview.FileExists ? File.ReadAllBytes(target) : null;
        WebConfigBackupRecord? backup = null;

        try
        {
            backup = CreateBackup(preview, original, backupFolder);
            if (!backup.ReadBackOk)
                return new HttpsPolicyResult(
                    false,
                    $"The backup was written but could not be read back, so web.config was not changed. {backup.ReadBackNote}",
                    "",
                    backup);

            var temporary = target + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                File.WriteAllText(temporary, preview.UpdatedText, Utf8NoBom);
                File.Move(temporary, target, overwrite: true);
            }
            finally
            {
                if (File.Exists(temporary))
                    File.Delete(temporary);
            }

            var check = Verify(target, options);
            if (check != "")
            {
                Restore(target, original);
                return new HttpsPolicyResult(
                    false,
                    $"web.config was read back but does not contain the expected change: {check}. The previous file was put back.",
                    "",
                    backup);
            }

            return new HttpsPolicyResult(
                true,
                "",
                $"Updated {target}. Backup: {backup.BackupPath}. Restart the site or recycle its application pool to load the change.",
                backup);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or XmlException)
        {
            Restore(target, original);
            return new HttpsPolicyResult(false, ex.Message, "", backup);
        }
    }

    private static WebConfigBackupRecord CreateBackup(HttpsPolicyPreview preview, byte[]? original, string backupFolder)
    {
        Directory.CreateDirectory(backupFolder);

        var stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss-fff");
        var id = Guid.NewGuid().ToString("N")[..8];
        var prefix = $"webconfig-{stamp}-{id}";
        var jsonPath = Path.Combine(backupFolder, $"{prefix}.json");
        var copyPath = original is null
            ? ""
            : Path.Combine(backupFolder, $"{prefix}-web.config");

        var sha = original is null ? "" : Convert.ToHexString(SHA256.HashData(original));
        var readBackOk = true;
        var note = original is null ? "The file did not exist before the change." : "";

        if (original is not null)
        {
            File.WriteAllBytes(copyPath, original);
            var copy = File.ReadAllBytes(copyPath);
            var copySha = Convert.ToHexString(SHA256.HashData(copy));
            readBackOk = copy.Length == original.Length && copySha == sha;
            note = readBackOk
                ? $"Backup read back: {copy.Length} bytes, SHA-256 {copySha}."
                : $"Backup read back did not match the original (expected {sha}, got {copySha}).";
        }

        var record = new WebConfigBackupRecord(
            jsonPath,
            DateTime.Now,
            DateTime.UtcNow,
            preview.SiteName,
            preview.WebConfigPath,
            copyPath,
            original is not null,
            sha,
            readBackOk,
            note);

        try
        {
            File.WriteAllText(jsonPath, JsonSerializer.Serialize(record, RecordOptions));
        }
        catch
        {
            if (copyPath.Length > 0 && File.Exists(copyPath))
                File.Delete(copyPath);
            throw;
        }

        return record;
    }

    /// <summary>Reads the written file back and names the first expected setting that is missing.</summary>
    private static string Verify(string path, HttpsPolicyOptions options)
    {
        XDocument document;
        try
        {
            document = XDocument.Parse(File.ReadAllText(path));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or XmlException)
        {
            return "the file could not be read or parsed (" + ex.Message + ")";
        }

        if (options.AddHsts && !HasHsts(document))
            return "the HSTS header is missing";

        if (options.AddRedirect && !HasRedirect(document))
            return "the HTTPS redirect rule is missing";

        return "";
    }

    private static void Restore(string target, byte[]? original)
    {
        try
        {
            if (original is null)
            {
                if (File.Exists(target))
                    File.Delete(target);
            }
            else
            {
                File.WriteAllBytes(target, original);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            _ = ex;
            // The apply error already says the change failed; this is best effort.
        }
    }

    private static HttpsPolicyPreview Fail(string siteName, string path, string error) =>
        new(false, error, siteName, path, false, false, false, "", "", "");

    private static XDocument NewDocument() =>
        new(new XElement("configuration", new XElement("system.webServer")));

    private static string Build(XDocument document, HttpsPolicyOptions options)
    {
        var root = document.Root!;
        var server = root.Element("system.webServer");
        if (server is null)
        {
            server = new XElement("system.webServer");
            root.Add(server);
        }

        if (options.AddHsts)
        {
            var httpProtocol = server.Element("httpProtocol") ?? Add(server, "httpProtocol");
            var headers = httpProtocol.Element("customHeaders") ?? Add(httpProtocol, "customHeaders");
            var header = headers.Elements("add")
                .FirstOrDefault(e => string.Equals((string?)e.Attribute("name"), HstsHeaderName, StringComparison.OrdinalIgnoreCase));

            if (header is null)
            {
                headers.Add(new XElement("add",
                    new XAttribute("name", HstsHeaderName),
                    new XAttribute("value", HstsValue)));
            }
            else
            {
                header.SetAttributeValue("value", HstsValue);
            }
        }

        if (options.AddRedirect)
        {
            var rewrite = server.Element("rewrite") ?? Add(server, "rewrite");
            var rules = rewrite.Element("rules") ?? Add(rewrite, "rules");
            var rule = rules.Elements("rule")
                .FirstOrDefault(e => string.Equals((string?)e.Attribute("name"), RedirectRuleName, StringComparison.Ordinal));

            rule?.Remove();
            rules.Add(new XElement("rule",
                new XAttribute("name", RedirectRuleName),
                new XAttribute("stopProcessing", "true"),
                new XElement("match", new XAttribute("url", "(.*)")),
                new XElement("conditions",
                    new XElement("add",
                        new XAttribute("input", "{HTTPS}"),
                        new XAttribute("pattern", "off"),
                        new XAttribute("ignoreCase", "true"))),
                new XElement("action",
                    new XAttribute("type", "Redirect"),
                    new XAttribute("url", RedirectUrl),
                    new XAttribute("redirectType", "Permanent"))));
        }

        return document.ToString();
    }

    private static XElement Add(XElement parent, string name)
    {
        var element = new XElement(name);
        parent.Add(element);
        return element;
    }

    private static bool HasHsts(XDocument document) =>
        document.Descendants("customHeaders")
            .Elements("add")
            .Any(e => string.Equals((string?)e.Attribute("name"), HstsHeaderName, StringComparison.OrdinalIgnoreCase));

    private static bool HasRedirect(XDocument document) =>
        document.Descendants("rule")
            .Any(e => string.Equals((string?)e.Attribute("name"), RedirectRuleName, StringComparison.Ordinal));

    private static string Describe(string path, bool fileExists, bool hasHsts, bool hasRedirect, HttpsPolicyOptions options)
    {
        var parts = new List<string>
        {
            fileExists ? $"web.config found at {path}." : $"web.config does not exist yet; it will be created at {path}."
        };

        parts.Add(hasHsts ? "HSTS is already set." : "HSTS is not set.");
        parts.Add(hasRedirect ? "The MICRON HTTPS redirect rule is already present." : "No MICRON HTTPS redirect rule is present.");

        if (options.AddRedirect)
            parts.Add("The redirect needs the IIS URL Rewrite module; without it, IIS ignores the rule.");

        parts.Add("The current file is copied to the backup folder and read back before any write.");
        return string.Join(" ", parts);
    }
}
