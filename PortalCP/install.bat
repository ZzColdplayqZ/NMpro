@echo off
rem Install PortalCP credential provider. Run as Administrator.
rem No parenthesised if-blocks: the "(x86)" in paths would break cmd parsing.
setlocal
net session >nul 2>&1
if errorlevel 1 goto :noadmin

set SRC=%~dp0src\build\PortalCP.dll
set DST=%SystemRoot%\System32\PortalCP.dll
if not exist "%SRC%" goto :nodll

copy /y "%SRC%" "%DST%" >nul
if errorlevel 1 goto :fail

regsvr32 /s "%DST%"
if errorlevel 1 goto :regfail

echo [OK] installed and registered: %DST%
exit /b 0

:noadmin
echo [ERROR] Administrator rights required. Right-click - Run as administrator.
exit /b 1

:nodll
echo [ERROR] DLL not found: "%SRC%"
echo         Build it first: src\build.bat
exit /b 1

:regfail
echo [ERROR] regsvr32 failed - the file was copied but not registered.
exit /b 1

:fail
echo [ERROR] copy failed - is the DLL locked by a running logon UI?
exit /b 1
