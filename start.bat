@echo off
REM Start the GitHub PAT injection proxy (wrapper for start.ps1).
setlocal
chcp 65001 >nul
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0start.ps1" %*
if errorlevel 1 (
    echo.
    echo [x] Proxy exited with an error. See log above.
    pause
)
