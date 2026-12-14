using System.Globalization;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;
using MicronIISSSLManager.Models;

namespace MicronIISSSLManager.Services;

/// <summary>Registry access, kept behind an interface so the hardening logic can be tested.</summary>
public interface IRegistryStore
{
    object? GetValue(string path, string name);
    void SetValue(string path, string name, object value, RegistryValueKind kind);
    void DeleteValue(string path, string name);
}

/// <summary>Reads and writes the real machine registry.</summary>
public sealed class WindowsRegistryStore : IRegistryStore
{
    public object? GetValue(string path, string name)
    {
        using var key = Registry.LocalMachine.OpenSubKey(path);
        return key?.GetValue(name);
    }

    public void SetValue(string path, string name, object value, RegistryValueKind kind)
    {
        using var key = Registry.LocalMachine.CreateSubKey(path, writable: true);
        key.SetValue(name, value, kind);
    }

    public void DeleteValue(string path, string name)
    {
        using var key = Registry.LocalMachine.OpenSubKey(path, writable: true);
        key?.DeleteValue(name, throwOnMissingValue: false);
    }
}

/// <summary>
/// Builds and applies SCHANNEL hardening profiles: weak protocols, ciphers and hashes off, TLS 1.2
/// and 1.3 on, and a modern cipher suite order. The compatibility profile keeps TLS 1.0/1.1 for old
/// clients. Either profile changes the whole machine, not one site.
/// </summary>
public static class TlsHardeningService
{
    private const string Schannel = @"SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL";
    private const string SuiteOrderPath = @"SOFTWARE\Policies\Microsoft\Cryptography\Configuration\SSL\00010002";

    public const string ModernProfileName = "Modern (recommended)";

    private static readonly JsonSerializerOptions BackupOptions = new() { WriteIndented = true };

    /// <summary>
    /// TLS 1.3 suites first, then ECDHE with AES-GCM. No CBC, no DHE, no static RSA key exchange,
    /// no RC4 and no 3DES. Schannel has no TLS 1.2 ChaCha20 suite, so only the TLS 1.3 one is listed.
    /// This order also removes the export suites that FREAK and Logjam use.
    /// </summary>
    public const string ModernSuiteOrder =
        "TLS_AES_256_GCM_SHA384,TLS_AES_128_GCM_SHA256,TLS_CHACHA20_POLY1305_SHA256," +
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256," +
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256";

    /// <summary>
    /// TLS 1.3 first, then ECDHE AES-GCM. It keeps AES-CBC and static RSA suites because clients
    /// that only speak TLS 1.0 or 1.1 need them. No RC4, 3DES, DES or NULL suite is listed.
    /// </summary>
    public const string CompatibilitySuiteOrder =
        "TLS_AES_256_GCM_SHA384,TLS_AES_128_GCM_SHA256,TLS_CHACHA20_POLY1305_SHA256," +
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256," +
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256," +
        "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384,TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256," +
        "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384,TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256," +
        "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA,TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA," +
        "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA," +
        "TLS_RSA_WITH_AES_256_GCM_SHA384,TLS_RSA_WITH_AES_128_GCM_SHA256," +
        "TLS_RSA_WITH_AES_256_CBC_SHA256,TLS_RSA_WITH_AES_128_CBC_SHA256," +
        "TLS_RSA_WITH_AES_256_CBC_SHA,TLS_RSA_WITH_AES_128_CBC_SHA";

    public const string CompatibilityProfileName = "Compatibility (keeps TLS 1.0/1.1)";

    /// <summary>Every value the modern profile writes, in a stable order.</summary>
    public static IReadOnlyList<TlsHardeningChange> ModernProfile() => Build(keepTls10: false);

    /// <summary>The same as modern, but TLS 1.0 and 1.1 stay on for old clients.</summary>
    public static IReadOnlyList<TlsHardeningChange> CompatibilityProfile() => Build(keepTls10: true);

    private static List<TlsHardeningChange> Build(bool keepTls10)
    {
        var changes = new List<TlsHardeningChange>();

        foreach (var protocol in new[] { "SSL 2.0", "SSL 3.0" })
        {
            foreach (var side in new[] { "Server", "Client" })
                AddProtocol(changes, protocol, side, enabled: false);
        }

        foreach (var protocol in new[] { "TLS 1.0", "TLS 1.1" })
        {
            foreach (var side in new[] { "Server", "Client" })
                AddProtocol(changes, protocol, side, enabled: keepTls10);
        }

        foreach (var protocol in new[] { "TLS 1.2", "TLS 1.3" })
        {
            foreach (var side in new[] { "Server", "Client" })
                AddProtocol(changes, protocol, side, enabled: true);
        }

        // "Triple DES 168" is the key name current Windows uses. "Triple DES 168/168" is the older
        // name that some builds still read. RC2 has 40, 56 and 128-bit keys only.
        foreach (var cipher in new[]
                 {
                     "RC4 128/128", "RC4 64/128", "RC4 56/128", "RC4 40/128",
                     "RC2 128/128", "RC2 56/128", "RC2 40/128",
                     "Triple DES 168", "Triple DES 168/168", "DES 56/56", "NULL"
                 })
            changes.Add(new($@"{Schannel}\Ciphers\{cipher}", "Enabled", 0, RegistryValueKind.DWord, $"Cipher {cipher} enabled"));

        changes.Add(new($@"{Schannel}\Hashes\MD5", "Enabled", 0, RegistryValueKind.DWord, "Hash MD5 enabled"));
        // The SSL Cipher Suite Order policy stores this as REG_SZ text, comma separated.
        changes.Add(new(SuiteOrderPath, "Functions", keepTls10 ? CompatibilitySuiteOrder : ModernSuiteOrder,
            RegistryValueKind.String, "Cipher suite order"));

        return changes;
    }

    private static void AddProtocol(List<TlsHardeningChange> changes, string protocol, string side, bool enabled)
    {
        var path = $@"{Schannel}\Protocols\{protocol}\{side}";
        var name = side.ToLowerInvariant();
        changes.Add(new(path, "Enabled", enabled ? 1 : 0, RegistryValueKind.DWord,
            $"{protocol} ({name}) enabled"));
        changes.Add(new(path, "DisabledByDefault", enabled ? 0 : 1, RegistryValueKind.DWord,
            enabled ? $"{protocol} ({name}) enabled by default" : $"{protocol} ({name}) disabled by default"));
    }

    /// <summary>
    /// Reports a machine that SCHANNEL policy does not harden. A missing value counts as not turned
    /// off, because the Windows default applies and this profile exists to replace that default.
    /// </summary>
    public static HealthFinding? Audit(IRegistryStore store)
    {
        var protocols = new List<string>();
        var critical = false;

        foreach (var protocol in new[] { "SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1" })
        {
            var path = $@"{Schannel}\Protocols\{protocol}\Server";
            var enabled = Dword(store, path, "Enabled");
            var disabledByDefault = Dword(store, path, "DisabledByDefault");
            if (enabled == 0 || disabledByDefault == 1)
                continue;

            protocols.Add(protocol);
            if (protocol is "SSL 2.0" or "SSL 3.0" && enabled == 1)
                critical = true;
        }

        var weak = new List<string>();
        foreach (var (key, label) in new[]
                 {
                     ("RC4 128/128", "RC4"), ("RC4 64/128", "RC4 64/128"),
                     ("RC4 56/128", "RC4 56/128"), ("RC4 40/128", "RC4 40/128"),
                     ("RC2 128/128", "RC2 128/128"), ("RC2 56/128", "RC2 56/128"),
                     ("RC2 40/128", "RC2 40/128"), ("Triple DES 168", "3DES"),
                     ("DES 56/56", "DES"), ("NULL", "NULL")
                 })
        {
            var enabled = Dword(store, $@"{Schannel}\Ciphers\{key}", "Enabled");
            if (enabled == 0)
                continue;

            weak.Add(label);
            if (enabled == 1)
                critical = true;
        }

        var md5 = Dword(store, $@"{Schannel}\Hashes\MD5", "Enabled");
        if (md5 != 0)
        {
            weak.Add("MD5");
            if (md5 == 1)
                critical = true;
        }

        if (protocols.Count == 0 && weak.Count == 0)
            return null;

        var reasons = new List<string>();
        if (protocols.Count > 0)
            reasons.Add("protocols " + string.Join(", ", protocols));
        if (weak.Count > 0)
            reasons.Add("weak algorithms " + string.Join(", ", weak));

        return new HealthFinding
        {
            Severity = critical ? "Critical" : "Warning",
            Category = "TLS hardening",
            Target = "SCHANNEL (machine-wide)",
            Message = $"SCHANNEL policy does not turn off {string.Join(" and ", reasons)}. Windows may still allow them. " +
                      "Apply the modern TLS profile, then restart IIS or Windows.",
            ActionLabel = "Open TLS Hardening",
            ActionKind = FindingActionKind.HardenTls
        };
    }

    private static int? Dword(IRegistryStore store, string path, string name) =>
        store.GetValue(path, name) is { } value ? Convert.ToInt32(value, CultureInfo.InvariantCulture) : null;

    /// <summary>How the current value reads in the preview grid.</summary>
    public static string CurrentText(TlsHardeningChange change, IRegistryStore store)
    {
        var value = store.GetValue(change.Path, change.Name);
        if (value is null)
            return "(not set)";

        if (change.Kind == RegistryValueKind.DWord)
            return TlsHardeningChange.DwordText(change.Name, Convert.ToInt32(value, CultureInfo.InvariantCulture));

        var text = AsText(value);
        return text.Length <= 80 ? text : text[..77] + "…";
    }

    /// <summary>Writes every value. Returns how many were written before any failure.</summary>
    public static (int Applied, string Error) Apply(IReadOnlyList<TlsHardeningChange> changes, IRegistryStore store)
    {
        var applied = 0;
        try
        {
            foreach (var change in changes)
            {
                store.SetValue(change.Path, change.Name, change.TargetValue, change.Kind);
                applied++;
            }

            return (applied, "");
        }
        catch (Exception ex)
        {
            return (applied, ex.Message);
        }
    }

    /// <summary>Values that do not read back as written.</summary>
    public static IReadOnlyList<TlsHardeningChange> Verify(IReadOnlyList<TlsHardeningChange> changes, IRegistryStore store) =>
        changes.Where(change => !Matches(change, store)).ToList();

    /// <summary>True when the current value equals the target.</summary>
    public static bool Matches(TlsHardeningChange change, IRegistryStore store)
    {
        var value = store.GetValue(change.Path, change.Name);
        if (value is null)
            return false;

        if (change.Kind == RegistryValueKind.DWord)
            return Convert.ToInt32(value, CultureInfo.InvariantCulture) ==
                   Convert.ToInt32(change.TargetValue, CultureInfo.InvariantCulture);

        return string.Equals(AsText(value), change.TargetValue.ToString(), StringComparison.Ordinal);
    }

    /// <summary>Text of a value. A multi-string (the local cipher order list) is joined with commas.</summary>
    private static string AsText(object value) =>
        value is string[] parts ? string.Join(",", parts) : value.ToString() ?? "";

    /// <summary>JSON of the values as they are now, so a restore can put them back.</summary>
    public static string CreateBackup(IReadOnlyList<TlsHardeningChange> changes, IRegistryStore store)
    {
        var entries = changes.Select(change =>
        {
            var value = store.GetValue(change.Path, change.Name);
            return new BackupEntry
            {
                Path = change.Path,
                Name = change.Name,
                Existed = value is not null,
                Value = value is null ? "" : AsText(value),
                // Store the type that is really there: a GPO may hold the suite order as a
                // multi-string even though the profile writes it as text.
                Kind = (value switch
                {
                    string[] => RegistryValueKind.MultiString,
                    int => RegistryValueKind.DWord,
                    _ => change.Kind
                }).ToString()
            };
        }).ToList();

        return JsonSerializer.Serialize(
            new BackupFile { CreatedUtc = DateTime.UtcNow, Entries = entries },
            BackupOptions);
    }

    /// <summary>Puts back the values in a backup file. Missing values are deleted again.</summary>
    public static (int Restored, string Error) Restore(string backupJson, IRegistryStore store)
    {
        try
        {
            var backup = JsonSerializer.Deserialize<BackupFile>(backupJson);
            if (backup is null)
                return (0, "The backup file is empty or not valid JSON.");

            var restored = 0;
            foreach (var entry in backup.Entries)
            {
                if (!entry.Existed)
                {
                    store.DeleteValue(entry.Path, entry.Name);
                    restored++;
                    continue;
                }

                var kind = Enum.Parse<RegistryValueKind>(entry.Kind);
                object value = kind switch
                {
                    RegistryValueKind.DWord => int.Parse(entry.Value, CultureInfo.InvariantCulture),
                    RegistryValueKind.MultiString => entry.Value.Split(',', StringSplitOptions.RemoveEmptyEntries),
                    _ => entry.Value
                };
                store.SetValue(entry.Path, entry.Name, value, kind);
                restored++;
            }

            return (restored, "");
        }
        catch (Exception ex)
        {
            return (0, ex.Message);
        }
    }

    /// <summary>
    /// Values that do not match a backup after a restore. A group policy or another tool can put a
    /// value back, so the restore is checked, not assumed.
    /// </summary>
    public static IReadOnlyList<string> VerifyBackup(string backupJson, IRegistryStore store)
    {
        var backup = JsonSerializer.Deserialize<BackupFile>(backupJson);
        if (backup is null)
            return ["The backup file is empty or not valid JSON."];

        var wrong = new List<string>();
        foreach (var entry in backup.Entries)
        {
            var value = store.GetValue(entry.Path, entry.Name);
            var text = value is null ? null : AsText(value);
            var matches = entry.Existed ? string.Equals(text, entry.Value, StringComparison.Ordinal) : text is null;
            if (!matches)
                wrong.Add($"{entry.Name} ({entry.Path})");
        }

        return wrong;
    }

    /// <summary>A .reg file with the target state, for a manual import or a review by another admin.</summary>
    public static string ToRegFile(IReadOnlyList<TlsHardeningChange> changes)
    {
        var text = new StringBuilder();
        text.AppendLine("Windows Registry Editor Version 5.00");

        foreach (var group in changes.GroupBy(change => change.Path))
        {
            text.AppendLine();
            text.AppendLine($"[HKEY_LOCAL_MACHINE\\{group.Key}]");
            foreach (var change in group)
            {
                if (change.Kind == RegistryValueKind.DWord)
                {
                    var number = Convert.ToInt32(change.TargetValue, CultureInfo.InvariantCulture);
                    text.AppendLine($"\"{change.Name}\"=dword:{number.ToString("x8", CultureInfo.InvariantCulture)}");
                }
                else
                {
                    var value = (change.TargetValue.ToString() ?? "")
                        .Replace("\\", "\\\\", StringComparison.Ordinal)
                        .Replace("\"", "\\\"", StringComparison.Ordinal);
                    text.AppendLine($"\"{change.Name}\"=\"{value}\"");
                }
            }
        }

        return text.ToString();
    }

    private sealed class BackupFile
    {
        public DateTime CreatedUtc { get; set; }
        public List<BackupEntry> Entries { get; set; } = new();
    }

    private sealed class BackupEntry
    {
        public string Path { get; set; } = "";
        public string Name { get; set; } = "";
        public bool Existed { get; set; }
        public string Value { get; set; } = "";
        public string Kind { get; set; } = "";
    }
}
