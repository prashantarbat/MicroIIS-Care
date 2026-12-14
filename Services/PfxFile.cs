using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace MicronIISSSLManager.Services;

/// <summary>
/// A PFX read from disk and checked for one host name: where it is, what it carries, and the first
/// reason it cannot be used. The certificate is returned only when the check passed; the caller
/// disposes it.
/// </summary>
public sealed record PfxFileCheck(
    bool Ok,
    string Error,
    string PfxPath,
    byte[] Bytes,
    string Subject,
    string Thumbprint,
    string Expiry,
    X509Certificate2? Certificate);

/// <summary>
/// The checks every renewal PFX must pass before anything is written: it opens with the password
/// given, carries a private key, is inside its validity period and covers the host. Nothing is
/// written and no certificate store is touched. The wording is shared so a CCS store write and a
/// LocalMachine assignment refuse the same file for the same reason.
/// </summary>
public static class PfxFile
{
    public static PfxFileCheck Inspect(string pfxPath, string host, SecureString? password)
    {
        var cleanHost = (host ?? "").Trim().TrimEnd('.').ToLowerInvariant();
        if (cleanHost.Length == 0)
            return Fail(pfxPath, "Enter the host name the certificate is for.");

        byte[] bytes;
        try
        {
            bytes = File.ReadAllBytes(pfxPath);
        }
        catch (Exception ex)
        {
            return Fail(pfxPath, $"The PFX could not be read: {ex.Message}");
        }

        X509Certificate2 certificate;
        try
        {
            certificate = X509CertificateLoader.LoadPkcs12(bytes, Reveal(password), X509KeyStorageFlags.EphemeralKeySet);
        }
        catch (CryptographicException ex)
        {
            return Fail(pfxPath, $"The PFX could not be opened (wrong password?): {ex.Message}");
        }

        try
        {
            if (!certificate.HasPrivateKey)
                return Fail(pfxPath, "The PFX has no private key, so IIS cannot serve it.");

            if (certificate.NotAfter <= DateTime.Now)
                return Fail(pfxPath, $"The certificate expired on {certificate.NotAfter:yyyy-MM-dd}.");

            if (certificate.NotBefore > DateTime.Now)
                return Fail(pfxPath, $"The certificate is not valid until {certificate.NotBefore:yyyy-MM-dd}.");

            if (!CertificateService.CoversHost(certificate, cleanHost))
                return Fail(pfxPath, $"The certificate does not cover '{cleanHost}'.");

            return new PfxFileCheck(
                true,
                "",
                pfxPath,
                bytes,
                certificate.Subject,
                certificate.Thumbprint ?? "",
                certificate.NotAfter.ToString("yyyy-MM-dd"),
                certificate);
        }
        catch
        {
            certificate.Dispose();
            throw;
        }
    }

    private static PfxFileCheck Fail(string pfxPath, string error) =>
        new(false, error, pfxPath, Array.Empty<byte>(), "", "", "", null);

    /// <summary>The PFX password is turned into text only for the loader call; the buffer is zeroed.</summary>
    internal static string? Reveal(SecureString? secret)
    {
        if (secret is null || secret.Length == 0)
            return null;

        var pointer = Marshal.SecureStringToGlobalAllocUnicode(secret);
        try
        {
            return Marshal.PtrToStringUni(pointer);
        }
        finally
        {
            Marshal.ZeroFreeGlobalAllocUnicode(pointer);
        }
    }
}
