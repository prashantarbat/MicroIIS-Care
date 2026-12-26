@echo off
setlocal enableextensions

net session >nul 2>&1
if errorlevel 1 (
    echo ERROR: This script must run as administrator. Open cmd.exe with 'Run as administrator'.
    exit /b 1
)

echo Enabling IIS Web Server role and management components via DISM...
dism.exe /online /NoRestart /Enable-Feature /All ^
  /FeatureName:IIS-WebServerRole ^
  /FeatureName:IIS-WebServer ^
  /FeatureName:IIS-CommonHttpFeatures ^
  /FeatureName:IIS-DefaultDocument ^
  /FeatureName:IIS-StaticContent ^
  /FeatureName:IIS-HttpErrors ^
  /FeatureName:IIS-ManagementScriptingTools ^
  /FeatureName:IIS-ManagementConsole
if errorlevel 1 (
    if %errorlevel% neq 3010 (
        echo ERROR: DISM failed to enable IIS features ^(exit code %errorlevel%^).
        exit /b %errorlevel%
    )
    echo ERROR: Windows must restart before IIS is usable. Restart the runner, then run this script again.
    exit /b 3010
)

set "APPCMD=%SystemRoot%\System32\inetsrv\appcmd.exe"
if not exist "%APPCMD%" (
    echo ERROR: appcmd.exe was not found at "%APPCMD%".
    exit /b 1
)

set "REWRITE_DIR=%ProgramFiles%\IIS\URL Rewrite"
if not exist "%REWRITE_DIR%" (
    echo Installing IIS URL Rewrite module...
    set "MSI_PATH=%TEMP%\rewrite_amd64_en-US.msi"
    curl.exe -fsSL -o "%MSI_PATH%" "https://download.microsoft.com/download/1/2/8/128E2E22-C1B9-44A4-BE2A-5859ED1D4592/rewrite_amd64_en-US.msi"
    if errorlevel 1 (
        echo ERROR: Failed to download URL Rewrite installer.
        exit /b 1
    )
    msiexec.exe /i "%MSI_PATH%" /qn /norestart
    set "MSI_RC=%errorlevel%"
    del /f /q "%MSI_PATH%" >nul 2>&1
    if not "%MSI_RC%"=="0" (
        echo ERROR: msiexec failed installing URL Rewrite ^(exit code %MSI_RC%^).
        exit /b %MSI_RC%
    )
)

if not exist "%REWRITE_DIR%" (
    echo ERROR: URL Rewrite still is not installed at "%REWRITE_DIR%".
    exit /b 1
)

echo Configuring and starting W3SVC...
sc.exe config W3SVC start= auto >nul
net.exe start W3SVC >nul 2>&1

"%APPCMD%" list config /section:system.webServer/rewrite/rules >nul
if errorlevel 1 (
    echo ERROR: IIS did not accept the URL Rewrite section. Reinstall the URL Rewrite module.
    exit /b 1
)

echo IIS lab is ready.
exit /b 0
