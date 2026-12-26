# Publish & Authenticode Signing Guide

This guide explains how `MicroIIS-Care.exe` is published as a single-file executable, why signing requires a valid enterprise Code Signing certificate with a readable private key, and how to sign the binary before deploying to production IIS servers.

---

## 1. Publishing vs. Signing

| Environment | Signed Needed? | Command |
| --- | --- | --- |
| Local / Staging IIS testing | No (runs directly) | `Scripts\Publish-And-Sign.cmd` |
| Production servers / SmartScreen / AppLocker | Recommended / Required | `Scripts\Publish-And-Sign.cmd --auto-cert` *(or `--thumbprint` / `--pfx`)* |

Running `Scripts\Publish-And-Sign.cmd` without signing flags produces a ready-to-run binary at:

```text
publish\MicroIIS-Care.exe
```

---

## 2. Inspecting Available Code Signing Certificates

Run `--list-certs` via `cmd.exe` to inspect certificates in `CurrentUser\My` and `LocalMachine\My`:

```cmd
Scripts\Publish-And-Sign.cmd --list-certs
```

Look closely at these details in the `certutil` output:
- **`ValidNow`**: Certificate is within its `NotBefore`–`NotAfter` validity window.
- **`KeyReadable`**: Whether the current `cmd.exe` session can open the private key.
- **`SelfSigned`**: Enterprise CA-issued certificates show a non-matching issuer and subject.

### Common Issue: `"No provider was specified for the store or object"`
If a machine has an unrelated third-party or `LocalMachine\My` test certificate (for example, a printer driver test cert whose private key ACL is inaccessible to your user account), signing will fail with a missing-key/provider error.

**Resolution:** Obtain an enterprise Code Signing certificate issued by your internal PKI/IT team (into `CurrentUser\My` or as a `.pfx` file), or run `cmd.exe` elevated if your company stores a shared signing key in `LocalMachine\My` with your account granted read permission.

---

## 3. Signing Commands (`cmd.exe`)

### Option A: Auto-select a valid readable Code Signing certificate
```cmd
Scripts\Publish-And-Sign.cmd --auto-cert
```

### Option B: Sign with a specific thumbprint (replace with your real 40-char thumbprint)
```cmd
:: Publish and sign
Scripts\Publish-And-Sign.cmd --thumbprint 0123456789ABCDEF0123456789ABCDEF01234567

:: Or sign an already-published EXE without rebuilding
Scripts\Publish-And-Sign.cmd --sign-only --thumbprint 0123456789ABCDEF0123456789ABCDEF01234567
```

### Option C: Sign from an internal `.pfx` file
```cmd
Scripts\Publish-And-Sign.cmd --pfx D:\Certs\company-codesign.pfx --pfx-pass YOUR_PFX_PASSWORD

:: Or sign an already-published EXE
Scripts\Publish-And-Sign.cmd --sign-only --pfx D:\Certs\company-codesign.pfx --pfx-pass YOUR_PFX_PASSWORD
```

### Air-Gapped / Offline Timestamp Option
By default, `Publish-And-Sign.cmd` requests an RFC 3161 timestamp (`http://timestamp.digicert.com`) so the signature remains valid after certificate expiry. On isolated build hosts with no internet access, pass `--no-timestamp` (or specify your internal timestamp URL with `--timestamp`):

```cmd
Scripts\Publish-And-Sign.cmd --sign-only --pfx D:\Certs\company-codesign.pfx --no-timestamp
```

---

## 4. Verifying the Signed Executable

After signing completes, `Publish-And-Sign.cmd` verifies the executable automatically via `signtool.exe verify /pa`, or you can verify manually anytime:

```cmd
signtool.exe verify /pa .\publish\MicroIIS-Care.exe
```

A production-ready binary reports `Successfully verified`.

---

## 5. Internal / Lab Code Signing Setup (No `.pfx` Required, Pure C# + `cmd.exe`)

If you do not have an enterprise CA Code Signing template or `.pfx` file yet and want an internal/lab Authenticode certificate with a public `.cer` ready for Group Policy (GPO):

```cmd
:: 1. Generate internal Code Signing cert in CurrentUser\My + export public .cer + GPO guide
Scripts\Setup-InternalCodeSign.cmd --org "Your Organization"

:: Or generate, trust on this lab machine, and sign publish\MicroIIS-Care.exe in one step:
Scripts\Setup-InternalCodeSign.cmd --org "Your Organization" --trust-local --sign
```

This creates:
- A pure C# **Code Signing** certificate (`1.3.6.1.5.5.7.3.3`) in `CurrentUser\My` (no PowerShell, no `.pfx` file needed on disk)
- `publish\codesign\MicroIIS-Care-CodeSign.cer` (public certificate only — safe to distribute)
- `publish\codesign\GPO-DEPLOYMENT-INSTRUCTIONS.txt` (exact steps for `Trusted Root Certification Authorities` + `Trusted Publishers`)

> **Note:** On machines where `MicroIIS-Care-CodeSign.cer` has **not** been imported into `Trusted Root Certification Authorities` and `Trusted Publishers` (via GPO or `certutil.exe -addstore`), `signtool.exe verify /pa` will report `NotTrusted`. For public/external distribution, use a publicly trusted Code Signing CA.
