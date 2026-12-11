@echo off
rem Sledgehammer self-test in Forza Horizon 6 (offline only: needs the firewall rule from README.txt): double-click to run.
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0selftest.ps1" -Game fh6 %*
echo.
pause
