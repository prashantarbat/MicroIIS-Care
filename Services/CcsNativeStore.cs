using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32;

namespace MicronIISSSLManager.Services;

internal sealed record CcsNativeSnapshot(
    bool IisConfigured,
    bool FeatureInstalled,
    bool KeyExists,
    IReadOnlyDictionary<string, string> Values);

internal interface ICcsConfigStore
{
    CcsNativeSnapshot ReadSnapshot();

    CcsAdminResult EnableOrConfigure(
        string storePath,
        string shareIdentity,
        SecureString? sharePassword,
        SecureString? privateKeyPassword);

    CcsAdminResult Disable();

    CcsAdminResult Clear();
}

/// <summary>
/// Reads and writes IIS Central Certificate Store (CCS) configuration natively via the 64-bit
/// Windows Registry and Win32 DPAPI without launching <c>powershell.exe</c>.
/// </summary>
internal sealed class CcsNativeStore : ICcsConfigStore
{
    internal const string ComponentsRegistryPath = @"SOFTWARE\Microsoft\InetStp\Components";
    internal const string CcsRegistryPath = @"SOFTWARE\Microsoft\IIS\CentralCertProvider";
    private const uint CryptProtectUiForbidden = 0x1;
    private const uint CryptProtectLocalMachine = 0x4;

    public CcsNativeSnapshot ReadSnapshot()
    {
        var inetsrv = Path.Combine(Environment.SystemDirectory, "inetsrv");
        var iisConfigured = Directory.Exists(Path.Combine(inetsrv, "config"));
        if (!iisConfigured)
        {
            return new CcsNativeSnapshot(
                false,
                false,
                false,
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase));
        }

        using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        var componentInstalled = IsComponentInstalled(baseKey, inetsrv);

        using var ccsKey = baseKey.OpenSubKey(CcsRegistryPath, writable: false);
        if (ccsKey is null)
        {
            return new CcsNativeSnapshot(
                true,
                componentInstalled,
                false,
                new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase));
        }

        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var enabledValue = ccsKey.GetValue("Enabled");
        if (TryParseEnabledValue(enabledValue, out var enabled))
            values["Enabled"] = enabled ? bool.TrueString : bool.FalseString;

        var storePath = ReadFirstText(ccsKey, "CertStoreLocation", "CertificateStoreName", "StoreName", "Path", "PhysicalPath");
        if (storePath.Length > 0)
            values["CertStoreLocation"] = storePath;

        var userName = ReadFirstText(ccsKey, "UserName", "Username", "Identity");
        if (userName.Length > 0)
            values["UserName"] = userName;

        if (HasConfiguredSecret(ccsKey, "Password"))
            values["Password"] = "configured";

        if (HasConfiguredSecret(ccsKey, "PrivateKeyPassword"))
            values["PrivateKeyPassword"] = "configured";

        return new CcsNativeSnapshot(true, componentInstalled || ccsKey is not null, true, values);
    }

    public CcsAdminResult EnableOrConfigure(
        string storePath,
        string shareIdentity,
        SecureString? sharePassword,
        SecureString? privateKeyPassword)
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            var inetsrv = Path.Combine(Environment.SystemDirectory, "inetsrv");
            using var existing = baseKey.OpenSubKey(CcsRegistryPath, writable: false);
            if (!IsComponentInstalled(baseKey, inetsrv) && existing is null)
                return new CcsAdminResult(false, "IIS Central Certificate Store (Web-CertProvider) is not installed on this server.");

            using var key = baseKey.CreateSubKey(CcsRegistryPath, writable: true);
            if (key is null)
                return new CcsAdminResult(false, $"Could not open registry key HKLM\\{CcsRegistryPath} for writing.");

            key.SetValue("Enabled", 1, RegistryValueKind.DWord);

            if (!string.IsNullOrWhiteSpace(storePath))
                key.SetValue("CertStoreLocation", storePath.Trim(), RegistryValueKind.String);

            if (!string.IsNullOrWhiteSpace(shareIdentity))
                key.SetValue("UserName", shareIdentity.Trim(), RegistryValueKind.String);

            if (sharePassword is not null)
            {
                var protectedBytes = ProtectSecretLocalMachine(sharePassword);
                key.SetValue("Password", protectedBytes, RegistryValueKind.Binary);
            }

            if (privateKeyPassword is not null)
            {
                var protectedBytes = ProtectSecretLocalMachine(privateKeyPassword);
                key.SetValue("PrivateKeyPassword", protectedBytes, RegistryValueKind.Binary);
            }

            return new CcsAdminResult(true, "");
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException
                                       or IOException or InvalidOperationException)
        {
            return new CcsAdminResult(false, ex.Message);
        }
    }

    public CcsAdminResult Disable()
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            var inetsrv = Path.Combine(Environment.SystemDirectory, "inetsrv");
            using var key = baseKey.OpenSubKey(CcsRegistryPath, writable: true);
            if (key is null)
            {
                return IsComponentInstalled(baseKey, inetsrv)
                    ? new CcsAdminResult(true, "")
                    : new CcsAdminResult(false, "IIS Central Certificate Store (Web-CertProvider) is not installed on this server.");
            }

            key.SetValue("Enabled", 0, RegistryValueKind.DWord);
            return new CcsAdminResult(true, "");
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            return new CcsAdminResult(false, ex.Message);
        }
    }

    public CcsAdminResult Clear()
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            var inetsrv = Path.Combine(Environment.SystemDirectory, "inetsrv");
            using var key = baseKey.OpenSubKey(CcsRegistryPath, writable: true);
            if (key is null)
            {
                return IsComponentInstalled(baseKey, inetsrv)
                    ? new CcsAdminResult(true, "")
                    : new CcsAdminResult(false, "IIS Central Certificate Store (Web-CertProvider) is not installed on this server.");
            }

            key.SetValue("Enabled", 0, RegistryValueKind.DWord);
            foreach (var name in new[] { "CertStoreLocation", "CertificateStoreName", "StoreName", "PhysicalPath", "UserName", "Username", "Identity", "Password", "PrivateKeyPassword" })
                key.DeleteValue(name, throwOnMissingValue: false);

            return new CcsAdminResult(true, "");
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        {
            return new CcsAdminResult(false, ex.Message);
        }
    }

    internal static bool IsComponentInstalled(RegistryKey localMachine64, string inetsrvDirectory)
    {
        using var components = localMachine64.OpenSubKey(ComponentsRegistryPath, writable: false);
        if (components?.GetValue("CentralCertProvider") is int flag && flag != 0)
            return true;

        return File.Exists(Path.Combine(inetsrvDirectory, "CertStore.dll"));
    }

    internal static bool TryParseEnabledValue(object? rawValue, out bool enabled)
    {
        switch (rawValue)
        {
            case int number:
                enabled = number != 0;
                return true;
            case long longNumber:
                enabled = longNumber != 0;
                return true;
            case string text when bool.TryParse(text, out var parsed):
                enabled = parsed;
                return true;
            case string text when int.TryParse(text, out var numeric):
                enabled = numeric != 0;
                return true;
            default:
                enabled = false;
                return false;
        }
    }

    internal static string ReadFirstText(RegistryKey key, params string[] names)
    {
        foreach (var name in names)
        {
            if (key.GetValue(name) is string value && value.Trim().Length > 0)
                return value.Trim();
        }

        return "";
    }

    internal static bool HasConfiguredSecret(RegistryKey key, string valueName)
    {
        var raw = key.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
        return raw switch
        {
            byte[] bytes => bytes.Length > 0,
            string text => !string.IsNullOrWhiteSpace(text),
            _ => false
        };
    }

    internal static byte[] ProtectSecretLocalMachine(SecureString secret)
    {
        var unicodePtr = Marshal.SecureStringToGlobalAllocUnicode(secret);
        byte[]? plainBytes = null;
        var inputHandle = default(GCHandle);
        var outputBlob = default(DataBlob);

        try
        {
            var byteCount = secret.Length * 2;
            // CryptProtectData rejects pbData == NULL with ERROR_INVALID_PARAMETER even when cbData == 0.
            plainBytes = new byte[Math.Max(1, byteCount)];
            if (byteCount > 0)
                Marshal.Copy(unicodePtr, plainBytes, 0, byteCount);

            inputHandle = GCHandle.Alloc(plainBytes, GCHandleType.Pinned);
            var inputBlob = new DataBlob
            {
                cbData = byteCount,
                pbData = inputHandle.AddrOfPinnedObject()
            };

            if (!CryptProtectData(
                    ref inputBlob,
                    null,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    IntPtr.Zero,
                    CryptProtectLocalMachine | CryptProtectUiForbidden,
                    out outputBlob))
            {
                var err = Marshal.GetLastWin32Error();
                throw new InvalidOperationException($"DPAPI CryptProtectData failed (Win32 error {err}).");
            }

            var protectedBytes = new byte[outputBlob.cbData];
            if (outputBlob.cbData > 0 && outputBlob.pbData != IntPtr.Zero)
                Marshal.Copy(outputBlob.pbData, protectedBytes, 0, outputBlob.cbData);

            return protectedBytes;
        }
        finally
        {
            if (outputBlob.pbData != IntPtr.Zero)
                LocalFree(outputBlob.pbData);

            if (inputHandle.IsAllocated)
                inputHandle.Free();

            if (plainBytes is not null)
                Array.Clear(plainBytes);

            Marshal.ZeroFreeGlobalAllocUnicode(unicodePtr);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct DataBlob
    {
        public int cbData;
        public IntPtr pbData;
    }

    [DllImport("crypt32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CryptProtectData(
        ref DataBlob pDataIn,
        string? szDataDescr,
        IntPtr pOptionalEntropy,
        IntPtr pvReserved,
        IntPtr pPromptStruct,
        uint dwFlags,
        out DataBlob pDataOut);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr LocalFree(IntPtr hMem);

    internal static SecureString? TryReadPrivateKeyPassword()
    {
        try
        {
            using var baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using var ccsKey = baseKey.OpenSubKey(CcsRegistryPath, writable: false);
            if (ccsKey?.GetValue("PrivateKeyPassword") is not byte[] encrypted || encrypted.Length == 0)
                return null;

            var plainBytes = ProtectedData.Unprotect(encrypted, null, DataProtectionScope.LocalMachine);
            try
            {
                var passwordText = Encoding.Unicode.GetString(plainBytes).TrimEnd('\0');
                var secure = new SecureString();
                foreach (var ch in passwordText)
                    secure.AppendChar(ch);
                secure.MakeReadOnly();
                return secure;
            }
            finally
            {
                Array.Clear(plainBytes);
            }
        }
        catch
        {
            return null;
        }
    }
}
