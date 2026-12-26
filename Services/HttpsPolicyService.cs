using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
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
public sealed partial class HttpsPolicyService
{
    public const string HstsHeaderName = "Strict-Transport-Security";
    public const string HstsValue = "max-age=31536000";
    public const string HstsPreloadValue = "max-age=31536000; includeSubDomains; preload";
    public const string RedirectRuleName = "MICRON redirect HTTP to HTTPS";
    public const string RedirectUrl = "https://{HTTP_HOST}/{R:1}";

    private static readonly (string Name, string Value)[] RecommendedSecurityHeaders =
    [
        ("X-Content-Type-Options", "nosniff"),
        ("X-Frame-Options", "SAMEORIGIN"),
        ("Referrer-Policy", "strict-origin-when-cross-origin"),
        ("Content-Security-Policy", "frame-ancestors 'self'")
    ];

    private static readonly JsonSerializerOptions RecordOptions = new() { WriteIndented = true };
    private static readonly UTF8Encoding Utf8NoBom = new(false);

    // Legacy declarations such as windows-1252 need the code-page encodings, which .NET does not
    // load by default.
    static HttpsPolicyService() => Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);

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
                original = ReadText(path);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
            {
                return Fail(siteName, path, $"Could not read web.config: {ex.Message}");
            }
        }

        XDocument document;
        try
        {
            document = original.Length == 0 ? NewDocument() : ParseXmlSafely(original);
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
        byte[]? original = null;
        WebConfigBackupRecord? backup = null;
        var written = false;

        try
        {
            // The operator reviewed this text. Refuse the write when the file changed since then,
            // so a second editor's change is not lost.
            if (preview.FileExists)
            {
                if (!File.Exists(target) ||
                    !string.Equals(ReadText(target), preview.OriginalText, StringComparison.Ordinal))
                    return new HttpsPolicyResult(false,
                        $"{target} changed after the preview. Open the preview again and retry. Nothing was written.", "", null);

                original = File.ReadAllBytes(target);
            }
            else if (File.Exists(target))
            {
                return new HttpsPolicyResult(false,
                    $"{target} was created after the preview. Open the preview again and retry. Nothing was written.", "", null);
            }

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
                written = true;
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
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            if (written)
                Restore(target, original);
            return new HttpsPolicyResult(false, ex.Message, "", backup);
        }
    }

    /// <summary>
    /// Reads the web.config backup records in a folder, newest first. A record for another file is
    /// skipped, and a broken record is reported in <paramref name="warnings"/> instead of stopping
    /// the list.
    /// </summary>
    public IReadOnlyList<WebConfigBackupRecord> GetBackups(
        string backupFolder,
        string webConfigPath,
        out IReadOnlyList<string> warnings)
    {
        var readWarnings = new List<string>();
        warnings = readWarnings;
        var records = new List<WebConfigBackupRecord>();

        if (!Directory.Exists(backupFolder))
            return records;

        foreach (var path in Directory.EnumerateFiles(backupFolder, "webconfig-*.json"))
        {
            try
            {
                var record = JsonSerializer.Deserialize<WebConfigBackupRecord>(File.ReadAllText(path), RecordOptions);
                if (record is null)
                {
                    readWarnings.Add($"{Path.GetFileName(path)} contains no web.config backup and was skipped.");
                    continue;
                }

                if (!string.Equals(record.WebConfigPath, webConfigPath, StringComparison.OrdinalIgnoreCase))
                    continue;

                records.Add(record);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
            {
                readWarnings.Add($"Could not read {Path.GetFileName(path)}: {ex.Message}");
            }
        }

        return records.OrderByDescending(r => r.CreatedUtc).ToList();
    }

    /// <summary>
    /// Puts a recorded web.config back. The backup copy is read and hashed first, the write goes to
    /// a temporary name, and the target is read back and hashed again. When the file did not exist
    /// before the change, the restore removes the file that the change created.
    /// </summary>
    public WebConfigRestoreResult Restore(WebConfigBackupRecord record)
    {
        var target = record.WebConfigPath;

        if (!record.ReadBackOk)
            return new WebConfigRestoreResult(false,
                "This backup did not pass its read-back check when it was written, so it is not restored.", "");

        try
        {
            if (!record.PreviouslyExisted)
            {
                if (File.Exists(target))
                    File.Delete(target);

                return new WebConfigRestoreResult(true, "", $"Removed {target}, which did not exist before the change.");
            }

            if (record.BackupPath.Length == 0 || !File.Exists(record.BackupPath))
                return new WebConfigRestoreResult(false,
                    $"The backup copy is missing: {record.BackupPath}. Nothing was changed.", "");

            var bytes = File.ReadAllBytes(record.BackupPath);
            var hash = Convert.ToHexString(SHA256.HashData(bytes));
            if (record.Sha256.Length > 0 && !string.Equals(hash, record.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                return new WebConfigRestoreResult(false,
                    $"The backup copy does not match its recorded hash. Nothing was changed.\n\n" +
                    $"Recorded: {record.Sha256}\nFound: {hash}", "");
            }

            var temporary = target + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                File.WriteAllBytes(temporary, bytes);
                File.Move(temporary, target, overwrite: true);
            }
            finally
            {
                if (File.Exists(temporary))
                    File.Delete(temporary);
            }

            var restored = File.ReadAllBytes(target);
            var restoredHash = Convert.ToHexString(SHA256.HashData(restored));
            if (!string.Equals(restoredHash, hash, StringComparison.OrdinalIgnoreCase))
            {
                return new WebConfigRestoreResult(false,
                    $"The restored file does not match the backup. It was read back with hash {restoredHash} instead of {hash}.", "");
            }

            return new WebConfigRestoreResult(true, "",
                $"Restored {target} from {record.BackupPath} ({bytes.Length} bytes, SHA-256 read back and matched). " +
                "Restart the site or recycle its application pool to load it.");
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return new WebConfigRestoreResult(false, ex.Message, "");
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
            if (File.Exists(jsonPath))
                File.Delete(jsonPath);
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
            document = ParseXmlSafely(ReadText(path));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or XmlException)
        {
            return "the file could not be read or parsed (" + ex.Message + ")";
        }

        if (options.AddHsts && !HasHsts(document))
            return "the HSTS header is missing";

        if (options.AddRedirect && !HasRedirect(document))
            return "the HTTPS redirect rule is missing";

        if (options.AddSecurityHeaders && !HasAllSecurityHeaders(document))
            return "one or more recommended security headers are missing";

        if (options.RemoveServerHeader && !HasRemoveServerHeader(document))
            return "removeServerHeader=\"true\" is missing";

        if (options.SecureHttpCookies && !HasSecureHttpCookies(document))
            return "httpCookies httpOnlyCookies/requireSSL attributes are missing";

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

    private static XDocument ParseXmlSafely(string xmlContent, LoadOptions options = LoadOptions.None)
    {
        var settings = new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null
        };
        using var reader = XmlReader.Create(new StringReader(xmlContent), settings);
        return XDocument.Load(reader, options);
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
            var hstsVal = options.IncludeHstsSubDomainsAndPreload ? HstsPreloadValue : HstsValue;
            UpsertCustomHeader(server, HstsHeaderName, hstsVal);
        }

        if (options.AddSecurityHeaders)
        {
            foreach (var (name, val) in RecommendedSecurityHeaders)
                UpsertCustomHeader(server, name, val);
        }

        if (options.RemoveServerHeader)
        {
            var security = server.Element("security") ?? Add(server, "security");
            var filtering = security.Element("requestFiltering") ?? Add(security, "requestFiltering");
            filtering.SetAttributeValue("removeServerHeader", "true");
        }

        if (options.SecureHttpCookies)
        {
            var systemWeb = root.Element("system.web") ?? Add(root, "system.web");
            var httpCookies = systemWeb.Element("httpCookies") ?? Add(systemWeb, "httpCookies");
            httpCookies.SetAttributeValue("httpOnlyCookies", "true");
            httpCookies.SetAttributeValue("requireSSL", "true");
        }

        if (options.AddRedirect)
        {
            var rewrite = server.Element("rewrite") ?? Add(server, "rewrite");
            var rules = rewrite.Element("rules") ?? Add(rewrite, "rules");
            var rule = rules.Elements("rule")
                .FirstOrDefault(e => string.Equals((string?)e.Attribute("name"), RedirectRuleName, StringComparison.Ordinal));

            rule?.Remove();
            var conditions = new XElement("conditions",
                new XElement("add",
                    new XAttribute("input", "{HTTPS}"),
                    new XAttribute("pattern", "off"),
                    new XAttribute("ignoreCase", "true")));

            if (options.AllowAcmeHttpChallenge)
            {
                conditions.Add(new XElement("add",
                    new XAttribute("input", "{REQUEST_URI}"),
                    new XAttribute("pattern", @"^/\.well-known/acme-challenge/"),
                    new XAttribute("negate", "true"),
                    new XAttribute("ignoreCase", "true")));
            }

            rules.Add(new XElement("rule",
                new XAttribute("name", RedirectRuleName),
                new XAttribute("stopProcessing", "true"),
                new XElement("match", new XAttribute("url", "(.*)")),
                conditions,
                new XElement("action",
                    new XAttribute("type", "Redirect"),
                    new XAttribute("url", RedirectUrl),
                    new XAttribute("redirectType", "Permanent"))));
        }

        // The write always uses UTF-8, so a declaration from a legacy file must be changed too.
        // A kept windows-1252 declaration would describe the old bytes, not the new ones.
        if (document.Declaration is not null)
            document.Declaration.Encoding = "utf-8";

        // XDocument.ToString() omits the XML declaration, so put it back when the file had one.
        var body = document.ToString();
        return document.Declaration is null
            ? body
            : document.Declaration + Environment.NewLine + body;
    }

    /// <summary>
    /// Reads a file with the encoding its own declaration names, or with the byte-order mark when
    /// one is present. The result is plain text; the write converts it to UTF-8 and changes the
    /// declaration to match, so the declaration never names an encoding the bytes do not use.
    /// </summary>
    private static string ReadText(string path)
    {
        var bytes = File.ReadAllBytes(path);
        if (bytes.Length == 0)
            return "";

        if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
            return Encoding.UTF8.GetString(bytes, 3, bytes.Length - 3);

        if (bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
        {
            return bytes.Length >= 4 && bytes[2] == 0 && bytes[3] == 0
                ? Encoding.UTF32.GetString(bytes, 4, bytes.Length - 4)
                : Encoding.Unicode.GetString(bytes, 2, bytes.Length - 2);
        }

        if (bytes.Length >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF)
            return Encoding.BigEndianUnicode.GetString(bytes, 2, bytes.Length - 2);

        var declared = DeclaredEncodingName(bytes);
        if (declared.Length == 0)
            return Encoding.UTF8.GetString(bytes);

        Encoding encoding;
        try
        {
            encoding = Encoding.GetEncoding(
                declared, EncoderFallback.ExceptionFallback, DecoderFallback.ExceptionFallback);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException)
        {
            throw new InvalidOperationException(
                $"The file declares encoding \"{declared}\", which this tool cannot read. " +
                "Save the file as UTF-8 and try again.", ex);
        }

        return encoding.GetString(bytes);
    }

    /// <summary>Reads the encoding name from the XML declaration, or returns an empty string.</summary>
    private static string DeclaredEncodingName(byte[] bytes)
    {
        var head = Encoding.Latin1.GetString(bytes, 0, Math.Min(bytes.Length, 512));
        var end = head.IndexOf('>', StringComparison.Ordinal);
        if (end >= 0)
            head = head[..end];

        var match = EncodingDeclaration().Match(head);
        return match.Success ? match.Groups[1].Value.Trim() : "";
    }

    [GeneratedRegex("""encoding\s*=\s*["']([^"']+)["']""", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex EncodingDeclaration();

    private static XElement Add(XElement parent, string name)
    {
        var element = new XElement(name);
        parent.Add(element);
        return element;
    }

    private static void UpsertCustomHeader(XElement server, string name, string value)
    {
        var httpProtocol = server.Element("httpProtocol") ?? Add(server, "httpProtocol");
        var headers = httpProtocol.Element("customHeaders") ?? Add(httpProtocol, "customHeaders");
        var header = headers.Elements("add")
            .FirstOrDefault(e => string.Equals((string?)e.Attribute("name"), name, StringComparison.OrdinalIgnoreCase));

        if (header is null)
        {
            headers.Add(new XElement("add",
                new XAttribute("name", name),
                new XAttribute("value", value)));
        }
        else
        {
            header.SetAttributeValue("value", value);
        }
    }

    private static bool HasHsts(XDocument document) =>
        document.Descendants("customHeaders")
            .Elements("add")
            .Any(e => string.Equals((string?)e.Attribute("name"), HstsHeaderName, StringComparison.OrdinalIgnoreCase));

    private static bool HasAllSecurityHeaders(XDocument document) =>
        RecommendedSecurityHeaders.All(h =>
            document.Descendants("customHeaders")
                .Elements("add")
                .Any(e => string.Equals((string?)e.Attribute("name"), h.Name, StringComparison.OrdinalIgnoreCase)));

    private static bool HasRemoveServerHeader(XDocument document) =>
        document.Descendants("requestFiltering")
            .Any(e => string.Equals((string?)e.Attribute("removeServerHeader"), "true", StringComparison.OrdinalIgnoreCase));

    private static bool HasSecureHttpCookies(XDocument document) =>
        document.Descendants("httpCookies")
            .Any(e =>
                string.Equals((string?)e.Attribute("httpOnlyCookies"), "true", StringComparison.OrdinalIgnoreCase) &&
                string.Equals((string?)e.Attribute("requireSSL"), "true", StringComparison.OrdinalIgnoreCase));

    public static TransportProtocolStatus ReadHttpTransportStatus(IRegistryStore? registry = null)
    {
        registry ??= new WindowsRegistryStore();
        const string httpParams = @"SYSTEM\CurrentControlSet\Services\HTTP\Parameters";
        var isWin11Or2022Plus = Environment.OSVersion.Version.Build >= 20348;

        var h2 = ReadBoolReg(registry.GetValue(httpParams, "EnableHttp2"), defaultValue: true);
        var h3 = ReadBoolReg(registry.GetValue(httpParams, "EnableHttp3"), defaultValue: isWin11Or2022Plus);
        var altSvc = ReadBoolReg(registry.GetValue(httpParams, "EnableAltSvc"), defaultValue: isWin11Or2022Plus);

        var summary = $"HTTP/2: {(h2 ? "Enabled" : "Disabled")} | HTTP/3 (QUIC): {(h3 ? "Enabled" : "Disabled/Not configured")} | Alt-Svc: {(altSvc ? "On" : "Off")}";
        return new TransportProtocolStatus(h2, h3, altSvc, summary);
    }

    private static bool ReadBoolReg(object? raw, bool defaultValue) =>
        raw is int i ? i != 0 : defaultValue;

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
        {
            parts.Add(options.AllowAcmeHttpChallenge
                ? "Let's Encrypt /.well-known/acme-challenge/ paths stay excluded from the redirect so renewals keep working."
                : "All HTTP paths (including /.well-known/) will redirect to HTTPS.");
            parts.Add("The redirect needs the IIS URL Rewrite module; without it, IIS ignores the rule.");
        }

        if (options.AddSecurityHeaders)
            parts.Add("Security headers (X-Content-Type-Options, X-Frame-Options, Referrer-Policy, CSP frame-ancestors) will be written.");
        if (options.RemoveServerHeader)
            parts.Add("IIS Server header suppression (removeServerHeader=true) will be added.");
        if (options.SecureHttpCookies)
            parts.Add("ASP.NET httpCookies (httpOnlyCookies + requireSSL) will be enforced.");

        parts.Add("The current file is copied to the backup folder and read back before any write.");
        return string.Join(" ", parts);
    }
}
