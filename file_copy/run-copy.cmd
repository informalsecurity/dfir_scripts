@echo off
REM Double-click to run. Asks for admin rights, bypasses execution policy for this run only.
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting administrator rights...
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Collect-Files.ps1" %*
echo.
pause
