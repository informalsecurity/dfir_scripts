@echo off
REM Secure Recovery Triage launcher - run from the thumb drive as Administrator.
REM Usage: Run-Scan.cmd [config.json] [extra script args e.g. -SkipChecks FileSystem]
setlocal
set "SRT=%~dp0"

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [!] This must be run as Administrator. Right-click ^> Run as administrator.
    pause
    exit /b 5
)

set "CFG=%~1"
if "%CFG%"=="" set "CFG=%SRT%config.json"
shift

set "PS=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if exist "%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe" set "PS=%SystemRoot%\Sysnative\WindowsPowerShell\v1.0\powershell.exe"

"%PS%" -NoProfile -ExecutionPolicy Bypass -File "%SRT%Invoke-SecureRecoveryTriage.ps1" -ConfigPath "%CFG%" %1 %2 %3 %4 %5 %6
set "RC=%errorlevel%"

echo.
if "%RC%"=="0"  echo Result: NO INDICATORS FOUND
if "%RC%"=="1"  echo Result: REVIEW - suspicious items need analyst review
if "%RC%"=="2"  echo Result: INVESTIGATE - high-confidence indicators found
if "%RC%"=="3"  echo Result: INCONCLUSIVE - coverage gaps, cannot clear
if "%RC%"=="10" echo Result: SCAN ERROR - see log in Results folder
echo Results are in "%SRT%Results"
pause
exit /b %RC%
