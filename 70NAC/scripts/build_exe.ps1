# 70NAC 打包脚本：服务端 + 客户端 各出一个便携目录（onedir，双击 exe 即用）
#
#   powershell -ExecutionPolicy Bypass -File scripts\build_exe.ps1
#   powershell -ExecutionPolicy Bypass -File scripts\build_exe.ps1 -Target server
#
# 产物：
#   dist\70NAC-Server\70NAC-Server.exe   服务端（同级自动生成 data\，网页在 _internal\web）
#   dist\70NAC-Client\70NAC-Client.exe   客户端（首次运行弹窗填服务端地址，写 client.json）

param(
    [ValidateSet("all", "server", "client")]
    [string]$Target = "all",
    [switch]$Clean
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $root

function Invoke-PyInstaller {
    param([string[]]$Args)
    py -3 -m PyInstaller @Args
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller 打包失败（退出码 $LASTEXITCODE）" }
}

py -3 -c "import PyInstaller" 2>$null
if ($LASTEXITCODE -ne 0) {
    Write-Host "未安装 PyInstaller，正在安装…" -ForegroundColor Yellow
    py -3 -m pip install pyinstaller
}

if ($Clean) {
    foreach ($dir in @("build", "dist", "70NAC-Server.spec", "70NAC-Client.spec")) {
        if (Test-Path $dir) { Remove-Item $dir -Recurse -Force }
    }
}

if ($Target -eq "all" -or $Target -eq "server") {
    Write-Host "=== 打包服务端 ===" -ForegroundColor Cyan
    Invoke-PyInstaller @(
        "--noconfirm", "--clean", "--onedir", "--console",
        "--name", "70NAC-Server",
        "--add-data", "web;web",
        "--hidden-import", "server.web_api",
        "--hidden-import", "server.service",
        "run_server.py"
    )
}

if ($Target -eq "all" -or $Target -eq "client") {
    Write-Host "=== 打包客户端 ===" -ForegroundColor Cyan
    Invoke-PyInstaller @(
        "--noconfirm", "--clean", "--onedir", "--windowed",
        "--name", "70NAC-Client",
        "--add-data", "client/guard.js;.",
        "--hidden-import", "webview2_check",
        "client/main.py"
    )
}

Write-Host ""
Write-Host "打包完成：" -ForegroundColor Green
if ($Target -eq "all" -or $Target -eq "server") { Write-Host "  dist\70NAC-Server\70NAC-Server.exe" }
if ($Target -eq "all" -or $Target -eq "client") { Write-Host "  dist\70NAC-Client\70NAC-Client.exe" }
