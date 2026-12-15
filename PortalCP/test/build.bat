@echo off
rem Build portal_test.exe with the VS 2022 Build Tools toolchain (x64).
rem NOTE: no parenthesised if-blocks here - the "(x86)" in the vcvars path
rem       would otherwise terminate the block and break cmd parsing.
setlocal
set VCVARS=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat
if not exist "%VCVARS%" goto :novc
call "%VCVARS%" >nul
cd /d "%~dp0"
cl /nologo /W3 /EHsc /std:c++17 /utf-8 /Fe:portal_test.exe portal_test.cpp
if errorlevel 1 goto :fail
echo [OK] portal_test.exe built
exit /b 0

:novc
echo [ERROR] vcvars64.bat not found - install VS 2022 Build Tools first
exit /b 1

:fail
echo [ERROR] build failed
exit /b 1
