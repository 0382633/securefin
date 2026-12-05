@echo off
pushd "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Start-Demo.ps1"
set "demoExit=%ERRORLEVEL%"
popd
if not "%demoExit%"=="0" pause
exit /b %demoExit%
