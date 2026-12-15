@echo off
rem Uninstall PortalCP credential provider. Run as Administrator.
setlocal
net session >nul 2>&1
if errorlevel 1 goto :noadmin

set DST=%SystemRoot%\System32\PortalCP.dll

if exist "%DST%" regsvr32 /s /u "%DST%"
if exist "%DST%" del /f /q "%DST%" >nul 2>&1

echo [OK] unregistered. If the file could not be deleted it is still loaded by
echo      the logon UI - it will be removable after a reboot.
exit /b 0

:noadmin
echo [ERROR] Administrator rights required. Right-click - Run as administrator.
exit /b 1
