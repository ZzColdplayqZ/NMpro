@echo off
rem Build PortalCP.dll (x64). No parenthesised if-blocks: the "(x86)" in the
rem vcvars path would terminate the block and break cmd parsing.
setlocal
set VCVARS=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat
if not exist "%VCVARS%" goto :novc
call "%VCVARS%" >nul
cd /d "%~dp0"
if not exist build md build

cl /nologo /W3 /EHsc /std:c++17 /utf-8 /MT /O2 /LD ^
   /Fo:build\ /Fe:build\PortalCP.dll ^
   PortalCP.cpp PortalProvider.cpp PortalCredential.cpp PortalAuth.cpp PortalCommon.cpp ^
   /link /DEF:PortalCP.def /INCREMENTAL:NO ^
   ole32.lib oleaut32.lib advapi32.lib winhttp.lib secur32.lib credui.lib

if errorlevel 1 goto :fail
echo [OK] build\PortalCP.dll
exit /b 0

:novc
echo [ERROR] vcvars64.bat not found
exit /b 1

:fail
echo [ERROR] build failed
exit /b 1
