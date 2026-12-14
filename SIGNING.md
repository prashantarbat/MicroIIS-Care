# Publish & Authenticode Signing Guide

This guide explains how `MICRON-IIS-SSL-Manager.exe` is published as a single-file executable, why signing requires a valid enterprise Code Signing certificate with a readable private key, and how to sign the binary before deploying to production IIS servers.

---

## 1. Publishing vs. Signing

| Environment | Signed Needed? | Command |
| --- | --- | --- |
| Local / Staging IIS testing | No (runs directly) | `.\Scripts\Publish-And-Sign.ps1` |
| Production servers / SmartScreen / AppLocker | Recommended / Required | `.\Scripts\Publish-And-Sign.ps1 -AutoSelectCert` *(or `-CertThumbprint` / `-PfxPath`)* |

Running `.\Scripts\Publish-And-Sign.ps1` without signing flags produces a ready-to-run binary at:

```text
publish\MICRON-IIS-SSL-Manager.exe
```

---

## 2. Inspecting Available Code Signing Certificates

Run `-ListCerts` to inspect certificates in `CurrentUser\My` and `LocalMachine\My`:

```powershell
.\Scripts\Publish-And-Sign.ps1 -ListCerts
```

Look closely at these columns:
- **`ValidNow`**: Certificate is within its `NotBefore`–`NotAfter` validity window.
- **`KeyReadable`**: Whether the current PowerShell session can actually open the private key (`True` required).
- **`SelfSigned`**: `True` for test certs; enterprise CA-issued certificates show `False`.

### Common Issue: `"No provider was specified for the store or object"`
If a machine has an unrelated third-party or `LocalMachine\My` test certificate (for example, a printer driver test cert whose private key ACL is inaccessible to your user account), `KeyReadable` shows `False`. Attempting to sign with it produces:

```text
Authenticode signature status is 'UnknownError': No provider was specified for the store or object
```

**Resolution:** Obtain an enterprise Code Signing certificate issued by your internal PKI/IT team (into `CurrentUser\My` or as a `.pfx` file), or run elevated if your company stores a shared signing key in `LocalMachine\My` with your account granted read permission.

---

## 3. Signing Commands

### Option A: Auto-select a valid readable Code Signing certificate
```powershell
.\Scripts\Publish-And-Sign.ps1 -AutoSelectCert
```

### Option B: Sign with a specific thumbprint (replace with your real 40-char thumbprint)
```powershell
# Publish and sign
.\Scripts\Publish-And-Sign.ps1 -CertThumbprint 0123456789ABCDEF0123456789ABCDEF01234567

# Or sign an already-published EXE without rebuilding
.\Scripts\Publish-And-Sign.ps1 -SignOnly -CertThumbprint 0123456789ABCDEF0123456789ABCDEF01234567
```

### Option C: Sign from an internal `.pfx` file (prompts securely for password)
```powershell
.\Scripts\Publish-And-Sign.ps1 -PfxPath D:\Certs\company-codesign.pfx

# Or sign an already-published EXE
.\Scripts\Publish-And-Sign.ps1 -SignOnly -PfxPath D:\Certs\company-codesign.pfx
```

### Air-Gapped / Offline Timestamp Option
By default, `Publish-And-Sign.ps1` requests an RFC 3161 timestamp (`http://timestamp.digicert.com`) so the signature remains valid after certificate expiry. On isolated build hosts with no internet access, pass `-NoTimestamp` (or specify your internal timestamp URL with `-TimestampServer`):

```powershell
.\Scripts\Publish-And-Sign.ps1 -SignOnly -PfxPath D:\Certs\company-codesign.pfx -NoTimestamp
```

---

## 4. Verifying the Signed Executable

After signing completes, `Publish-And-Sign.ps1` verifies the executable automatically, or you can verify manually anytime:

```powershell
Get-AuthenticodeSignature .\publish\MICRON-IIS-SSL-Manager.exe | Format-List Status, StatusMessage, SignerCertificate, TimeStamperCertificate
```

A production-ready binary reports `Status : Valid`.

---

## 5. Optional: Lab-Only Self-Signed Certificate Test

If you want to test the signing workflow in an isolated lab before receiving an enterprise PKI certificate:

```powershell
$testCert = New-SelfSignedCertificate `
    -Type CodeSigningCert `
    -Subject 'CN=MICRON Internal Lab Code Signing' `
    -CertStoreLocation 'Cert:\CurrentUser\My'

.\Scripts\Publish-And-Sign.ps1 -SignOnly -CertThumbprint $testCert.Thumbprint -NoTimestamp
```

> **Note:** Windows marks executables signed with a self-signed certificate as untrusted (`NotTrusted`) until its public `.cer` is imported into `Trusted Root Certification Authorities` and `Trusted Publishers` on target machines. Never ship self-signed binaries to production—use an enterprise CA-issued Code Signing certificate for rollout.
