<#
    Prepares a disposable Windows machine for the IIS lab tests.
    It installs IIS, the management tools and the URL Rewrite module, then checks appcmd.

    It stops with a clear message when:
      - it is not running as administrator;
      - the ServerManager module is missing on Windows Server;
      - the DISM optional-feature commands are missing on Windows 11.

    Run it on the self-hosted runner once, or from the iis-lab workflow.
#>
$ErrorActionPreference = 'Stop'

function Assert-Administrator {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($identity)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw ("This script must run as administrator. Open PowerShell with 'Run as administrator' " +
            "(or start the self-hosted runner service with an administrator account) and run it again.")
    }
}

function Test-IsWindowsServer {
    $productType = (Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop).ProductType
    return $productType -ne 1
}

function Install-ServerFeature {
    param([string[]]$Names)

    if ($null -eq (Get-Command Install-WindowsFeature -ErrorAction SilentlyContinue)) {
        throw ("The ServerManager module is missing, so IIS cannot be installed. Install the IIS " +
            "management tools with 'Install-WindowsFeature ServerManager,Web-Mgmt-Tools,Web-Mgmt-Console' " +
            "from an elevated prompt, then run this script again.")
    }

    $result = Install-WindowsFeature -Name $Names -IncludeManagementTools -ErrorAction Stop
    if (-not $result.Success) {
        throw ("Installing the IIS features failed with exit code $($result.ExitCode). Read the errors " +
            "above, then install IIS in Server Manager and run this script again.")
    }

    if ("$($result.RestartNeeded)" -ne 'No') {
        throw "Windows must restart before IIS is usable. Restart the runner, then run this script again."
    }
}

function Install-ClientFeature {
    param([string[]]$Names)

    if ($null -eq (Get-Command Enable-WindowsOptionalFeature -ErrorAction SilentlyContinue)) {
        throw ("The DISM PowerShell module is missing, so IIS cannot be installed. Repair Windows " +
            "with 'DISM /Online /Cleanup-Image /RestoreHealth', then run this script again.")
    }

    foreach ($name in $Names) {
        $feature = Get-WindowsOptionalFeature -Online -FeatureName $name -ErrorAction Stop
        if ($feature.State -eq 'Enabled') {
            continue
        }

        $result = Enable-WindowsOptionalFeature -Online -FeatureName $name -NoRestart -ErrorAction Stop
        if ($result.RestartNeeded) {
            throw "Windows must restart before IIS is usable. Restart the runner, then run this script again."
        }
    }
}

Assert-Administrator

if (Test-IsWindowsServer) {
    Write-Host 'Installing IIS features with the ServerManager module...'
    Install-ServerFeature -Names @(
        'Web-Server',
        'Web-WebServer',
        'Web-Common-Http',
        'Web-Default-Doc',
        'Web-Static-Content',
        'Web-Http-Errors',
        'Web-Mgmt-Tools',
        'Web-Mgmt-Console'
    )
}
else {
    Write-Host 'Installing IIS optional features on Windows 11...'
    Install-ClientFeature -Names @(
        'IIS-WebServerRole',
        'IIS-WebServer',
        'IIS-CommonHttpFeatures',
        'IIS-DefaultDocument',
        'IIS-StaticContent',
        'IIS-HttpErrors',
        'IIS-ManagementScriptingTools',
        'IIS-ManagementConsole'
    )
}

$appcmd = Join-Path $env:SystemRoot 'System32\inetsrv\appcmd.exe'
if (-not (Test-Path $appcmd)) {
    throw ("appcmd.exe was not found at $appcmd. IIS is not usable yet. Restart the runner if Windows " +
        "asked for a restart, then run this script again.")
}

$rewritePath = Join-Path $env:ProgramFiles 'IIS\URL Rewrite'
if (-not (Test-Path $rewritePath)) {
    Write-Host 'Installing the URL Rewrite module...'
    if (Get-Command choco -ErrorAction SilentlyContinue) {
        choco install urlrewrite -y --no-progress
    }

    if (-not (Test-Path $rewritePath)) {
        # Direct download: a self-hosted image may have neither Chocolatey nor winget.
        $msi = Join-Path $env:TEMP 'rewrite_amd64_en-US.msi'
        $url = 'https://download.microsoft.com/download/1/2/8/128E2E22-C1B9-44A4-BE2A-5859ED1D4592/rewrite_amd64_en-US.msi'
        Write-Host "Downloading $url"
        Invoke-WebRequest -Uri $url -OutFile $msi -UseBasicParsing
        $install = Start-Process msiexec.exe -ArgumentList "/i `"$msi`" /qn /norestart" -Wait -PassThru
        Remove-Item -LiteralPath $msi -Force -ErrorAction SilentlyContinue
        if ($install.ExitCode -ne 0) {
            throw "The URL Rewrite installer failed with exit code $($install.ExitCode)."
        }
    }
}

if (-not (Test-Path $rewritePath)) {
    throw "URL Rewrite still is not installed at $rewritePath."
}

Write-Host 'Starting the IIS service...'
Start-Service W3SVC
Set-Service W3SVC -StartupType Automatic

& $appcmd list config /section:system.webServer/rewrite/rules | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw 'IIS did not accept the URL Rewrite section. Reinstall the URL Rewrite module.'
}

Write-Host 'IIS lab is ready. The runner account must be a local administrator to create sites and bindings.'
