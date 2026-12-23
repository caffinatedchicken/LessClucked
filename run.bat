@echo off
cd /d "%~dp0"
lessclucked.exe update
echo.
lessclucked.exe build
echo.
pause
