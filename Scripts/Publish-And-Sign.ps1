<#
.SYNOPSIS
    Publishes a single-file self-contained win-x64 build of MICRON IIS SSL Manager and optionally
    applies an Authenticode signature using an enterprise Code Signing certificate.

.EXAMPLE
    # Publish only (skip signing)
    .\Scripts\Publish-And-Sign.ps1

.EXAMPLE
    # Inspect available Code Signing certificates and whether the current session can read each key
    .\Scripts\Publish-And-Sign.ps1 -ListCerts

.EXAMPLE
    # Publish and sign with a specific Code Signing certificate thumbprint
    .\Scripts\Publish-And-Sign.ps1 -CertThumbprint AABBCCDDEEFF00112233445566778899AABBCCDD

.EXAMPLE
    # Publish and sign with an internal PFX code-signing certificate (prompts securely for password)
    .\Scripts\Publish-And-Sign.ps1 -PfxPath C:\Keys\internal-codesign.pfx

.EXAMPLE
    # Publish and auto-select the newest valid, key-accessible Code Signing certificate
    .\Scripts\Publish-And-Sign.ps1 -AutoSelectCert
#>
[CmdletBinding()]
param(
    [string]$Runtime = 'win-x64',
    [string]$OutputDir = '.\publish',
    [string]$CertThumbprint = '',
    [string]$PfxPath = '',
    [switch]$AutoSelectCert,
    [switch]$ListCerts,
    [string]$TimestampServer = 'http://timestamp.digicert.com',
    [switch]$NoTimestamp,
    [switch]$SignOnly
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
Push-Location $projectRoot

function Test-SigningKeyReadable {
    param([System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate)
    if ($null -eq $Certificate -or -not $Certificate.HasPrivateKey) {
        return $false
    }
    try {
        $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($Certificate)
        if ($null -ne $rsa) { return $true }
    } catch { }
    try {
        $ec = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($Certificate)
        if ($null -ne $ec) { return $true }
    } catch { }
    return $false
}

function Get-CodeSigningInventory {
    $now = Get-Date
    $items = @()
    foreach ($storePath in @('Cert:\CurrentUser\My', 'Cert:\LocalMachine\My')) {
        $certs = Get-ChildItem $storePath -CodeSigningCert -ErrorAction SilentlyContinue
        foreach ($c in $certs) {
            $items += [PSCustomObject]@{
                Store       = $storePath.Replace('Cert:\', '')
                Subject     = $c.Subject
                Issuer      = $c.Issuer
                Thumbprint  = $c.Thumbprint
                NotAfter    = $c.NotAfter
                SelfSigned  = ($c.Subject -eq $c.Issuer)
                ValidNow    = ($c.NotBefore -le $now -and $c.NotAfter -gt $now)
                KeyReadable = (Test-SigningKeyReadable $c)
                Certificate = $c
            }
        }
    }
    return $items
}

try {
    if ($ListCerts) {
        $inv = Get-CodeSigningInventory
        if ($inv.Count -eq 0) {
            Write-Host "No Code Signing certificates found in CurrentUser\My or LocalMachine\My." -ForegroundColor Yellow
        } else {
            $inv | Select-Object Store, KeyReadable, ValidNow, SelfSigned, Thumbprint, Subject | Format-Table -AutoSize
        }
        exit 0
    }

    $csproj = Join-Path $projectRoot 'MicronIISSSLManager.csproj'
    $resolvedOut = if ([System.IO.Path]::IsPathRooted($OutputDir)) { $OutputDir } else { Join-Path $projectRoot $OutputDir }

    if (-not $SignOnly) {
        Write-Host "Publishing $csproj ($Runtime -> $resolvedOut)..." -ForegroundColor Cyan
        & dotnet publish $csproj `
            -c Release `
            -r $Runtime `
            --self-contained true `
            -p:PublishSingleFile=true `
            -p:IncludeNativeLibrariesForSelfExtract=true `
            -p:EnableCompressionInSingleFile=true `
            -o $resolvedOut
        if ($LASTEXITCODE -ne 0) {
            throw "dotnet publish failed with exit code $LASTEXITCODE."
        }
    }

    $exePath = Join-Path $resolvedOut 'MICRON-IIS-SSL-Manager.exe'
    if (-not (Test-Path $exePath)) {
        throw "Published executable not found at '$exePath'."
    }

    $cert = $null
    if (-not [string]::IsNullOrWhiteSpace($PfxPath)) {
        if (-not (Test-Path $PfxPath)) {
            throw "PFX file not found: $PfxPath"
        }
        $pwd = Read-Host -AsSecureString "Enter password for code-signing PFX '$PfxPath'"
        $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2
        $cert.Import((Resolve-Path $PfxPath).Path, $pwd, [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::DefaultKeySet)
    }
    elseif (-not [string]::IsNullOrWhiteSpace($CertThumbprint)) {
        $clean = ($CertThumbprint -replace '[^A-Fa-f0-9]', '').ToUpperInvariant()
        $cert = Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My -ErrorAction SilentlyContinue |
            Where-Object { $_.Thumbprint -eq $clean -and $_.HasPrivateKey } |
            Select-Object -First 1
        if (-not $cert) {
            throw "No certificate with private key found for thumbprint '$clean' in CurrentUser\My or LocalMachine\My."
        }
        if (-not (Test-SigningKeyReadable $cert)) {
            throw "Certificate '$clean' ($($cert.Subject)) was found, but its private key cannot be accessed in this session. Try running PowerShell as Administrator or using a different certificate."
        }
    }
    elseif ($AutoSelectCert) {
        $inv = Get-CodeSigningInventory
        $candidate = $inv |
            Where-Object { $_.ValidNow -and $_.KeyReadable } |
            Sort-Object @{ Expression = { $_.SelfSigned }; Ascending = $true }, @{ Expression = { $_.Store -ne 'CurrentUser\My' }; Ascending = $true }, @{ Expression = { $_.NotAfter }; Descending = $true } |
            Select-Object -First 1

        if (-not $candidate) {
            Write-Host "`nAvailable Code Signing certificates on this machine:" -ForegroundColor Yellow
            if ($inv.Count -eq 0) {
                Write-Host "  (none found in CurrentUser\My or LocalMachine\My)"
            } else {
                $inv | Select-Object Store, KeyReadable, ValidNow, SelfSigned, Thumbprint, Subject | Format-Table -AutoSize
            }
            throw "No valid Code Signing certificate with a readable private key was found. Run as Administrator if your cert key is in LocalMachine\My, pass -PfxPath <file.pfx>, or run without -AutoSelectCert to publish unsigned."
        }
        $cert = $candidate.Certificate
    }

    if ($null -eq $cert) {
        Write-Host "`nPublish succeeded without Authenticode signing: $exePath" -ForegroundColor Yellow
        Write-Host "Pass -ListCerts, -CertThumbprint, -PfxPath, or -AutoSelectCert to sign before production rollout."
        exit 0
    }

    Write-Host "Signing '$exePath' using '$($cert.Subject)' ($($cert.Thumbprint))..." -ForegroundColor Cyan
    $signArgs = @{
        FilePath      = $exePath
        Certificate   = $cert
        HashAlgorithm = 'SHA256'
    }
    if (-not $NoTimestamp -and -not [string]::IsNullOrWhiteSpace($TimestampServer)) {
        $signArgs['TimestampServer'] = $TimestampServer
    }

    $sig = Set-AuthenticodeSignature @signArgs
    if ($sig.Status -ne 'Valid') {
        throw "Authenticode signature status is '$($sig.Status)': $($sig.StatusMessage)"
    }

    $verified = Get-AuthenticodeSignature -FilePath $exePath
    Write-Host "Signed OK: Status=$($verified.Status), Signer=$($verified.SignerCertificate.Subject), TimeStamper=$($verified.TimeStamperCertificate.Subject)" -ForegroundColor Green
}
finally {
    Pop-Location
}
