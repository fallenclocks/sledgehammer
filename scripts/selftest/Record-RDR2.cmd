@echo off
rem Record gameplay in Red Dead Redemption 2 for the AI discovery tools: double-click, play, quit.
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0selftest.ps1" -Game rdr2 -Scenario record %*
echo.
pause
