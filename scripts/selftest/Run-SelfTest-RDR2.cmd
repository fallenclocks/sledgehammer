@echo off
rem Sledgehammer self-test in Red Dead Redemption 2: double-click to run.
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0selftest.ps1" -Game rdr2 %*
echo.
pause
