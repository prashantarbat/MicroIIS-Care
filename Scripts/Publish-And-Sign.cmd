@echo off
setlocal enableextensions enabledelayedexpansion

set "SCRIPT_DIR=%~dp0"
set "REPO_ROOT=%SCRIPT_DIR%.."
set "RUNTIME=win-x64"
set "OUTDIR=%REPO_ROOT%\publish"
set "THUMBPRINT="
set "PFX_PATH="
set "PFX_PASS="
set "TIMESTAMP=http://timestamp.digicert.com"
set "SIGN_ONLY=0"
set "LIST_CERTS=0"
set "AUTO_CERT=0"

:parse_args
if "%~1"=="" goto done_args
if /I "%~1"=="--runtime" ( set "RUNTIME=%~2" & shift & shift & goto parse_args )
if /I "%~1"=="--out" ( set "OUTDIR=%~2" & shift & shift & goto parse_args )
if /I "%~1"=="--thumbprint" ( set "THUMBPRINT=%~2" & shift & shift & goto parse_args )
if /I "%~1"=="--pfx" ( set "PFX_PATH=%~2" & shift & shift & goto parse_args )
if /I "%~1"=="--pfx-pass" ( set "PFX_PASS=%~2" & shift & shift & goto parse_args )
if /I "%~1"=="--timestamp" ( set "TIMESTAMP=%~2" & shift & shift & goto parse_args )
if /I "%~1"=="--no-timestamp" ( set "TIMESTAMP=" & shift & goto parse_args )
if /I "%~1"=="--sign-only" ( set "SIGN_ONLY=1" & shift & goto parse_args )
if /I "%~1"=="--list-certs" ( set "LIST_CERTS=1" & shift & goto parse_args )
if /I "%~1"=="--auto-cert" ( set "AUTO_CERT=1" & shift & goto parse_args )
echo Unknown option: %~1
exit /b 1

:done_args
if "%LIST_CERTS%"=="1" (
    echo === CurrentUser\My Certificates ===
    certutil.exe -user -store My
    echo === LocalMachine\My Certificates ===
    certutil.exe -store My
    exit /b 0
)

if "%SIGN_ONLY%"=="0" (
    echo Publishing %REPO_ROOT%\MicronIISSSLManager.csproj ^(%RUNTIME% -^> %OUTDIR%^)...
    dotnet publish "%REPO_ROOT%\MicronIISSSLManager.csproj" -c Release -r "%RUNTIME%" --self-contained true -p:EnablePortableRids=true -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true -o "%OUTDIR%"
    if errorlevel 1 exit /b %errorlevel%
)

set "EXE_PATH=%OUTDIR%\MicroIIS-Care.exe"
if not exist "%EXE_PATH%" (
    echo ERROR: Published executable not found at "%EXE_PATH%".
    exit /b 1
)

if "%THUMBPRINT%"=="" if "%PFX_PATH%"=="" if "%AUTO_CERT%"=="0" (
    echo Publish complete ^(unsigned^): "%EXE_PATH%"
    echo Pass --list-certs, --thumbprint HASH, --pfx FILE, or --auto-cert to Authenticode-sign via signtool.exe.
    exit /b 0
)

set "SIGNTOOL="
for /f "delims=" %%S in ('where signtool.exe 2^>nul') do (
    if "!SIGNTOOL!"=="" set "SIGNTOOL=%%S"
)
if "%SIGNTOOL%"=="" if exist "%ProgramFiles(x86)%\Windows Kits\10\bin" (
    for /f "delims=" %%S in ('dir /b /s /o:n "%ProgramFiles(x86)%\Windows Kits\10\bin\signtool.exe" 2^>nul ^| findstr /I /E "\\x64\\signtool.exe"') do set "SIGNTOOL=%%S"
)
if "%SIGNTOOL%"=="" if exist "%ProgramFiles(x86)%\Windows Kits\10\bin" (
    for /f "delims=" %%S in ('dir /b /s /o:n "%ProgramFiles(x86)%\Windows Kits\10\bin\signtool.exe" 2^>nul ^| findstr /I /E "\\x86\\signtool.exe"') do set "SIGNTOOL=%%S"
)
if "%SIGNTOOL%"=="" if exist "%ProgramFiles(x86)%\Windows Kits\10\App Certification Kit\signtool.exe" (
    set "SIGNTOOL=%ProgramFiles(x86)%\Windows Kits\10\App Certification Kit\signtool.exe"
)
if "%SIGNTOOL%"=="" (
    echo ERROR: signtool.exe was not found. Install Windows 10/11 SDK Signing Tools.
    exit /b 1
)
echo Using signtool: "%SIGNTOOL%"

set "TS_ARGS="
if not "%TIMESTAMP%"=="" set "TS_ARGS=/tr "%TIMESTAMP%" /td SHA256"

if not "%PFX_PATH%"=="" (
    if not exist "%PFX_PATH%" (
        echo ERROR: PFX file not found: "%PFX_PATH%".
        echo Provide the real full path to your .pfx Code Signing certificate file.
        exit /b 1
    )
    if "%PFX_PASS%"=="" (
        "%SIGNTOOL%" sign /fd SHA256 /f "%PFX_PATH%" %TS_ARGS% "%EXE_PATH%"
    ) else (
        "%SIGNTOOL%" sign /fd SHA256 /f "%PFX_PATH%" /p "%PFX_PASS%" %TS_ARGS% "%EXE_PATH%"
    )
) else if not "%THUMBPRINT%"=="" (
    "%SIGNTOOL%" sign /fd SHA256 /sha1 "%THUMBPRINT%" %TS_ARGS% "%EXE_PATH%"
) else (
    "%SIGNTOOL%" sign /fd SHA256 /a %TS_ARGS% "%EXE_PATH%"
)
if errorlevel 1 exit /b %errorlevel%

"%SIGNTOOL%" verify /pa "%EXE_PATH%"
exit /b %errorlevel%
