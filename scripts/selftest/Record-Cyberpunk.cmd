@echo off
rem Record gameplay in Cyberpunk 2077 for the AI discovery tools: double-click, play, quit.
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0selftest.ps1" -Game cyberpunk -Scenario record %*
echo.
pause
