# Install the minimal MSVC toolchain needed to build PortalCP.dll:
#   - MSVC v143 build tools (x64/x86 compiler + linker + libs)
#   - Windows 11 SDK 22H2 (windows.h, credentialprovider.h, rc.exe, import libs)
# Deliberately NOT installing ATL / CMake / MFC to save disk space.
# Must be run elevated.
$log = Join-Path $PSScriptRoot "_vs_install.log"

function W($m) { ("[{0}] {1}" -f (Get-Date -Format "HH:mm:ss"), $m) | Out-File $log -Append -Encoding UTF8 }

Remove-Item $log -ErrorAction SilentlyContinue
W ("start  user={0}  elevated={1}  free={2}GB" -f $env:USERNAME,
    ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator),
    [math]::Round((Get-PSDrive C).Free / 1GB, 1))

& winget install --id Microsoft.VisualStudio.2022.BuildTools `
    --accept-package-agreements --accept-source-agreements `
    --override "--quiet --wait --norestart --nocache --add Microsoft.VisualStudio.Component.VC.Tools.x86.x64 --add Microsoft.VisualStudio.Component.Windows11SDK.22621" *>> $log
W ("winget exit={0}" -f $LASTEXITCODE)

$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (Test-Path $vswhere) {
    $path = & $vswhere -products * -property installationPath | Select-Object -First 1
    W ("installPath={0}" -f $path)
    $cl = Get-ChildItem -Path "$path\VC\Tools\MSVC" -Recurse -Filter cl.exe -ErrorAction SilentlyContinue | Select-Object -First 1
    W ("cl.exe={0}" -f $cl.FullName)
} else {
    W "vswhere missing - install likely failed"
}

$sdkInc = "${env:ProgramFiles(x86)}\Windows Kits\10\Include"
W ("WindowsSDK include={0}" -f (Test-Path $sdkInc))
$rc = Get-ChildItem -Path "${env:ProgramFiles(x86)}\Windows Kits\10\bin" -Recurse -Filter rc.exe -ErrorAction SilentlyContinue | Select-Object -First 1
W ("rc.exe={0}" -f $rc.FullName)
W ("free={0}GB" -f [math]::Round((Get-PSDrive C).Free / 1GB, 1))
W "done"
