#Requires -RunAsAdministrator
<#
    Prepares a disposable Windows machine for the IIS lab tests.
    It installs IIS, the management tools and the URL Rewrite module, then checks appcmd.
    Run it on the self-hosted runner once, or from the iis-lab workflow.
#>
$ErrorActionPreference = 'Stop'

function Install-LabFeature {
    param([string[]]$Names)

    if (Get-Command Install-WindowsFeature -ErrorAction SilentlyContinue) {
        Install-WindowsFeature -Name $Names -IncludeManagementTools | Out-Null
        return
    }

    # Windows 10/11 client: map the same roles to optional features.
    $map = @{
        'Web-Server'      = 'IIS-WebServerRole'
        'Web-Static-Content' = 'IIS-StaticContent'
        'Web-Default-Doc' = 'IIS-DefaultDocument'
        'Web-Mgmt-Console' = 'IIS-ManagementConsole'
        'Web-Mgmt-Tools'  = 'IIS-ManagementConsole'
    }
    foreach ($name in $Names) {
        $feature = if ($map.ContainsKey($name)) { $map[$name] } else { $name }
        if (Get-WindowsOptionalFeature -Online -FeatureName $feature -ErrorAction SilentlyContinue) {
            Enable-WindowsOptionalFeature -Online -FeatureName $feature -NoRestart -ErrorAction Stop | Out-Null
        }
    }
}

Write-Host 'Installing IIS features...'
Install-LabFeature -Names @(
    'Web-Server',
    'Web-WebServer',
    'Web-Common-Http',
    'Web-Default-Doc',
    'Web-Static-Content',
    'Web-Http-Errors',
    'Web-Mgmt-Tools',
    'Web-Mgmt-Console'
)

$appcmd = Join-Path $env:SystemRoot 'System32\inetsrv\appcmd.exe'
if (-not (Test-Path $appcmd)) {
    throw "appcmd.exe was not found at $appcmd. IIS did not install correctly."
}

$rewritePath = Join-Path $env:ProgramFiles 'IIS\URL Rewrite'
if (-not (Test-Path $rewritePath)) {
    Write-Host 'Installing the URL Rewrite module...'
    if (Get-Command choco -ErrorAction SilentlyContinue) {
        choco install urlrewrite -y --no-progress
    }
    elseif (Get-Command winget -ErrorAction SilentlyContinue) {
        winget install --id Microsoft.IIS.URLRewrite --silent --accept-package-agreements --accept-source-agreements
    }
    else {
        throw 'URL Rewrite is missing. Install it from https://www.iis.net/downloads/microsoft/url-rewrite (or install Chocolatey) and run this script again.'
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
