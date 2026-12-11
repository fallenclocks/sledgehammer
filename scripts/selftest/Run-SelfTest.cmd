@echo off
rem Sledgehammer self-test in Cyberpunk 2077: double-click to run.
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0selftest.ps1" -Game cyberpunk %*
echo.
pause
