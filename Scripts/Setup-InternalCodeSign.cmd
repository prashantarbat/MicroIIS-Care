@echo off
setlocal enableextensions enabledelayedexpansion

set "SCRIPT_DIR=%~dp0"
set "REPO_ROOT=%SCRIPT_DIR%.."
set "OUT_DIR=%REPO_ROOT%\publish\codesign"
set "CN=MicroIIS-Care Internal Code Signing"
set "ORG="
set "ALGO=RSA 3072"
set "DAYS=730"
set "TRUST_LOCAL=0"
set "MACHINE_STORE=0"
set "RUN_SIGN=0"
set "NO_TS=0"
set "OVERWRITE=0"
set "EXPORT_PFX=0"

:parse_args
if "%~1"=="" goto done_args
if /I "%~1"=="--cn" ( set "CN=%~2" & shift & shift & goto parse_args )
if /I "%~1"=="--org" ( set "ORG=%~2" & shift & shift & goto parse_args )
if /I "%~1"=="--algo" ( set "ALGO=%~2" & shift & shift & goto parse_args )
if /I "%~1"=="--days" ( set "DAYS=%~2" & shift & shift & goto parse_args )
if /I "%~1"=="--out-dir" ( set "OUT_DIR=%~2" & shift & shift & goto parse_args )
if /I "%~1"=="--trust-local" ( set "TRUST_LOCAL=1" & shift & goto parse_args )
if /I "%~1"=="--machine" ( set "MACHINE_STORE=1" & shift & goto parse_args )
if /I "%~1"=="--sign" ( set "RUN_SIGN=1" & shift & goto parse_args )
if /I "%~1"=="--no-timestamp" ( set "NO_TS=1" & shift & goto parse_args )
if /I "%~1"=="--overwrite" ( set "OVERWRITE=1" & shift & goto parse_args )
if /I "%~1"=="--pfx" ( set "EXPORT_PFX=1" & shift & goto parse_args )
if /I "%~1"=="--help" goto usage
if /I "%~1"=="-h" goto usage
echo Unknown option: %~1
exit /b 1

:usage
echo Usage: Setup-InternalCodeSign.cmd [options]
echo   --cn "NAME"        Certificate Common Name ^(default: MicroIIS-Care Internal Code Signing^)
echo   --org "ORG"        Optional Organization ^(O=^)
echo   --algo "RSA 3072"  RSA 2048, RSA 3072 ^(default^), or RSA 4096
echo   --days 730         Validity days ^(default: 730^)
echo   --out-dir "DIR"    Output directory for public .cer + GPO guide ^(default: publish\codesign^)
echo   --trust-local      Import public .cer into Trusted Root + TrustedPublisher on this PC
echo   --machine          Install into LocalMachine instead of CurrentUser ^(requires Admin^)
echo   --sign             Sign publish\MicroIIS-Care.exe immediately after generating cert
echo   --no-timestamp     Skip RFC 3161 timestamp when --sign is used ^(for offline hosts^)
echo   --overwrite        Overwrite existing .cer file
exit /b 0

:done_args
if not exist "%OUT_DIR%" mkdir "%OUT_DIR%"
set "CER_FILE=%OUT_DIR%\MicroIIS-Care-CodeSign.cer"
set "GUIDE_FILE=%OUT_DIR%\GPO-DEPLOYMENT-INSTRUCTIONS.txt"

set "APP_EXE="
if exist "%REPO_ROOT%\bin\Release\net10.0-windows\MicroIIS-Care.exe" set "APP_EXE=%REPO_ROOT%\bin\Release\net10.0-windows\MicroIIS-Care.exe"
if "%APP_EXE%"=="" if exist "%REPO_ROOT%\publish\MicroIIS-Care.exe" set "APP_EXE=%REPO_ROOT%\publish\MicroIIS-Care.exe"

set "MACHINE_FLAG="
if "%MACHINE_STORE%"=="1" set "MACHINE_FLAG=--machine"
set "OVERWRITE_FLAG="
if "%OVERWRITE%"=="1" set "OVERWRITE_FLAG=--overwrite"
set "PFX_ARGS="
if "%EXPORT_PFX%"=="1" set PFX_ARGS=--pfx "%OUT_DIR%\MicroIIS-Care-CodeSign.pfx"

set "TMP_OUT=%OUT_DIR%\codesign-create.tmp"
if exist "%TMP_OUT%" del /q "%TMP_OUT%" >nul 2>&1

if not "%APP_EXE%"=="" (
    start "" /b /wait "%APP_EXE%" --create-codesign-cert --cn "%CN%" --org "%ORG%" --algo "%ALGO%" --days "%DAYS%" --cer "%CER_FILE%" %MACHINE_FLAG% %OVERWRITE_FLAG% %PFX_ARGS% > "%TMP_OUT%"
) else (
    dotnet run --project "%REPO_ROOT%\MicronIISSSLManager.csproj" -c Release -- --create-codesign-cert --cn "%CN%" --org "%ORG%" --algo "%ALGO%" --days "%DAYS%" --cer "%CER_FILE%" %MACHINE_FLAG% %OVERWRITE_FLAG% %PFX_ARGS% > "%TMP_OUT%"
)
if errorlevel 1 (
    if exist "%TMP_OUT%" type "%TMP_OUT%" & del /q "%TMP_OUT%" >nul 2>&1
    exit /b 1
)

set "THUMBPRINT="
set "SUBJECT="
set "NOT_AFTER="
for /f "usebackq tokens=1,* delims==" %%A in ("%TMP_OUT%") do (
    if /I "%%A"=="THUMBPRINT" set "THUMBPRINT=%%B"
    if /I "%%A"=="SUBJECT" set "SUBJECT=%%B"
    if /I "%%A"=="NOT_AFTER" set "NOT_AFTER=%%B"
)
del /q "%TMP_OUT%" >nul 2>&1

if "%THUMBPRINT%"=="" (
    echo ERROR: Certificate generation did not return a thumbprint.
    exit /b 1
)

echo Created internal Code Signing certificate:
echo   Thumbprint : %THUMBPRINT%
echo   Subject    : %SUBJECT%
echo   Valid Until: %NOT_AFTER%
echo   Public .CER: %CER_FILE%

> "%GUIDE_FILE%" (
    echo MicroIIS-Care - Internal / Lab Code Signing GPO Deployment Guide
    echo =================================================================
    echo.
    echo Thumbprint : %THUMBPRINT%
    echo Subject    : %SUBJECT%
    echo Valid Until: %NOT_AFTER%
    echo Public Cert: %CER_FILE% ^(contains NO private key; safe to distribute^)
    echo.
    echo 1. Domain Group Policy ^(GPO^) Deployment ^(Recommended for Internal IIS Fleet^)
    echo    Open Group Policy Management Console ^(gpmc.msc^) -^> Edit target server GPO:
    echo      Computer Configuration -^> Policies -^> Windows Settings -^> Security Settings -^> Public Key Policies
    echo        a^) Right-click "Trusted Root Certification Authorities" -^> Import... -^> select MicroIIS-Care-CodeSign.cer
    echo        b^) Right-click "Trusted Publishers" -^> Import... -^> select MicroIIS-Care-CodeSign.cer
    echo.
    echo 2. Single Test / Staging Server Trust Command ^(Elevated cmd.exe, No PowerShell^)
    echo      certutil.exe -addstore Root "%CER_FILE%"
    echo      certutil.exe -addstore TrustedPublisher "%CER_FILE%"
    echo.
    echo 3. Current User Only ^(Non-Admin Lab Machine^)
    echo      certutil.exe -user -addstore Root "%CER_FILE%"
    echo      certutil.exe -user -addstore TrustedPublisher "%CER_FILE%"
    echo.
    echo 4. Sign MicroIIS-Care.exe with This Certificate
    echo      "%SCRIPT_DIR%Publish-And-Sign.cmd" --sign-only --thumbprint %THUMBPRINT%
    echo      ^(Add --no-timestamp on offline build machines^)
)
echo   GPO Guide  : %GUIDE_FILE%

if "%TRUST_LOCAL%"=="1" (
    echo.
    if "%MACHINE_STORE%"=="1" (
        echo Importing public .cer into LocalMachine\Root and LocalMachine\TrustedPublisher...
        certutil.exe -addstore Root "%CER_FILE%"
        if errorlevel 1 exit /b 1
        certutil.exe -addstore TrustedPublisher "%CER_FILE%"
        if errorlevel 1 exit /b 1
    ) else (
        echo Importing public .cer into CurrentUser\Root and CurrentUser\TrustedPublisher...
        certutil.exe -user -addstore Root "%CER_FILE%"
        if errorlevel 1 exit /b 1
        certutil.exe -user -addstore TrustedPublisher "%CER_FILE%"
        if errorlevel 1 exit /b 1
    )
)

if "%RUN_SIGN%"=="1" (
    echo.
    set "SIGN_FLAGS=--sign-only --thumbprint %THUMBPRINT%"
    if "%NO_TS%"=="1" set "SIGN_FLAGS=!SIGN_FLAGS! --no-timestamp"
    call "%SCRIPT_DIR%Publish-And-Sign.cmd" !SIGN_FLAGS!
    exit /b %errorlevel%
)

echo.
echo Next steps:
echo   1. Sign EXE : Scripts\Publish-And-Sign.cmd --sign-only --thumbprint %THUMBPRINT%
echo   2. Trust CER: Push "%CER_FILE%" via GPO ^(see "%GUIDE_FILE%"^) or run with --trust-local on lab PC.
exit /b 0
