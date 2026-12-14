#Requires -RunAsAdministrator
<#
    Removes sites, application pools and temp folders that a failed lab test left behind.
    It only touches names that start with MicronLab-.
#>
$ErrorActionPreference = 'Stop'

$administration = Join-Path $env:SystemRoot 'System32\inetsrv\Microsoft.Web.Administration.dll'
if (-not (Test-Path $administration)) {
    Write-Host 'IIS is not installed; nothing to clean.'
    exit 0
}

Add-Type -Path $administration
$manager = New-Object Microsoft.Web.Administration.ServerManager

$sites = @($manager.Sites | Where-Object { $_.Name -like 'MicronLab-*' })
foreach ($site in $sites) {
    Write-Host "Removing site $($site.Name)"
    [void]$manager.Sites.Remove($site)
}

$pools = @($manager.ApplicationPools | Where-Object { $_.Name -like 'MicronLab-*' })
foreach ($pool in $pools) {
    Write-Host "Removing application pool $($pool.Name)"
    [void]$manager.ApplicationPools.Remove($pool)
}

if ($sites.Count -gt 0 -or $pools.Count -gt 0) {
    $manager.CommitChanges()
}

Get-ChildItem -Path $env:TEMP -Directory -Filter 'MicronLab-*' -ErrorAction SilentlyContinue |
    ForEach-Object {
        Write-Host "Removing folder $($_.FullName)"
        Remove-Item -LiteralPath $_.FullName -Recurse -Force -ErrorAction SilentlyContinue
    }
