@echo off
rem ============================================================
rem  Build a single portable EXE (Windows, Python required to build).
rem  Requires PyInstaller:  py -3 -m pip install pyinstaller pillow
rem
rem  For a full installer (setup.exe), use instead:
rem      powershell -ExecutionPolicy Bypass -File scripts\build_installer.ps1
rem ============================================================

cd /d "%~dp0.."

echo [1/3] Checking PyInstaller ...
py -3 -m PyInstaller --version >nul 2>&1
if errorlevel 1 (
    echo     Installing PyInstaller ...
    py -3 -m pip install pyinstaller pillow
    if errorlevel 1 (
        echo     Failed. Run manually: py -3 -m pip install pyinstaller pillow
        pause
        exit /b 1
    )
)

echo [2/3] Installing dependencies ...
py -3 -m pip install -r requirements.txt

echo [3/3] Generating icon and building ...
py -3 scripts\make_icon.py
if errorlevel 1 (
    echo     Icon generation failed.
    pause
    exit /b 1
)

py -3 -m PyInstaller ^
    --noconfirm ^
    --clean ^
    --onefile ^
    --noconsole ^
    --name NMpro-portable ^
    --icon assets\app.ico ^
    --add-data "web;web" ^
    --hidden-import server.web_api ^
    --hidden-import server.gui ^
    run.py

if errorlevel 1 (
    echo.
    echo Build failed. See the errors above.
    pause
    exit /b 1
)

echo.
echo Done: dist\NMpro-portable.exe
echo Copy the exe anywhere and double-click it (a data folder is created next to it).
echo Note: listening on port 514 requires running as Administrator.
pause
