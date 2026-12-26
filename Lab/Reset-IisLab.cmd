@echo off
setlocal enableextensions

echo Cleaning up MicronLab-* IIS sites, pools, and temp folders using pure C#...
set "SCRIPT_DIR=%~dp0"
set "REPO_ROOT=%SCRIPT_DIR%.."
set "EXE_PATH=%REPO_ROOT%\bin\Release\net10.0-windows\MICRO-ISS-Manager.exe"

if exist "%EXE_PATH%" (
    "%EXE_PATH%" --lab-reset
    exit /b %errorlevel%
)

dotnet run --project "%REPO_ROOT%\MicronIISSSLManager.csproj" --no-build -- --lab-reset
if errorlevel 1 (
    for /d %%D in ("%TEMP%\MicronLab-*") do (
        echo Removing leftover folder %%~fD
        rd /s /q "%%~fD"
    )
)
exit /b 0
