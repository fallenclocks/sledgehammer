@echo off
rem Record gameplay in Forza Horizon 6 for the AI discovery tools: double-click, play, quit.
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0selftest.ps1" -Game fh6 -Scenario record %*
echo.
pause
