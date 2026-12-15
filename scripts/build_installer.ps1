# 注意：本脚本不需要管理员权限（注册计划任务的提权发生在安装阶段）。
<#
.SYNOPSIS
    一键生成安装包：图标 -> 打包程序 -> 生成 setup.exe（NSIS）

.DESCRIPTION
    依赖：
      * Python 3 + PyInstaller   (py -3 -m pip install pyinstaller pillow)
      * NSIS 3                   (winget install NSIS.NSIS)  仅生成安装包时需要

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\build_installer.ps1
    powershell -ExecutionPolicy Bypass -File .\scripts\build_installer.ps1 -SkipApp
#>
param(
    [string]$Python = "",
    [string]$Makensis = "",
    [switch]$SkipApp        # 只重新生成安装包，不重新打包程序
)

$ErrorActionPreference = "Stop"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $scriptDir
Set-Location $root

function Resolve-PythonCmd {
    # 返回数组：第一个元素是可执行文件，其余是固定参数。
    # 优先用 py.exe 启动器，避免因为用户名含中文导致路径解析出错。
    if ($Python) { return @($Python) }
    $pyLauncher = Join-Path $env:WINDIR "py.exe"
    if (Test-Path $pyLauncher) { return @($pyLauncher, "-3") }
    foreach ($name in @("python.exe", "python3.exe")) {
        $cmd = Get-Command $name -ErrorAction SilentlyContinue
        if ($cmd -and $cmd.Source -notlike "*WindowsApps*") { return @($cmd.Source) }
    }
    throw "未找到 Python 3。"
}

function Resolve-Makensis {
    if ($Makensis) { return $Makensis }
    $candidates = @(
        (Join-Path ${env:ProgramFiles(x86)} 'NSIS\makensis.exe'),
        (Join-Path $env:ProgramFiles 'NSIS\makensis.exe'),
        (Join-Path ${env:ProgramFiles(x86)} 'NSIS\Bin\makensis.exe'),
        (Join-Path $env:LOCALAPPDATA 'Programs\NSIS\makensis.exe')
    )
    foreach ($item in $candidates) {
        if ($item -and (Test-Path $item)) { return $item }
    }
    $cmd = Get-Command makensis.exe -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    throw "未找到 NSIS 的 makensis.exe。请先安装：winget install NSIS.NSIS"
}

$pythonCmd = Resolve-PythonCmd
$pythonExe = $pythonCmd[0]
$pythonArgs = @()
if ($pythonCmd.Count -gt 1) { $pythonArgs = $pythonCmd[1..($pythonCmd.Count - 1)] }
Write-Host "Python     : $pythonExe $($pythonArgs -join ' ')"

if (-not $SkipApp) {
    Write-Host ""
    Write-Host "[1/3] 生成程序图标 ..."
    & $pythonExe @pythonArgs (Join-Path $scriptDir 'make_icon.py')
    if ($LASTEXITCODE -ne 0) { throw "图标生成失败" }

    Write-Host ""
    Write-Host "[2/3] 打包程序（PyInstaller，目录模式）..."
    # 先清掉上次的产物，交给 PyInstaller 自己删在部分环境下会被安全软件/沙箱拦截
    foreach ($stale in @((Join-Path $root 'build'), (Join-Path $root 'dist\NMpro'))) {
        if (Test-Path -LiteralPath $stale) {
            Write-Host ("      清理旧产物: " + $stale)
            Remove-Item -LiteralPath $stale -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    & $pythonExe @pythonArgs -m PyInstaller `
        --noconfirm `
        --clean `
        --onedir `
        --noconsole `
        --name NMpro `
        --icon (Join-Path $root 'assets\app.ico') `
        --add-data "$(Join-Path $root 'web');web" `
        --add-data "$(Join-Path $root 'assets');assets" `
        --hidden-import server.web_api `
        --hidden-import server.gui `
        --collect-submodules lark_oapi `
        (Join-Path $root 'run.py')
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller 打包失败" }
}

if (-not (Test-Path (Join-Path $root 'dist\NMpro\NMpro.exe'))) {
    throw "没有找到 dist\NMpro\NMpro.exe，请先完成程序打包。"
}

$makensisExe = Resolve-Makensis
Write-Host ""
Write-Host "[3/3] 生成安装包（NSIS）..."
Write-Host "makensis   : $makensisExe"
& $makensisExe /V2 (Join-Path $root 'installer\NMpro.nsi')
if ($LASTEXITCODE -ne 0) { throw "NSIS 编译失败" }

Write-Host ""
Write-Host "==============================================="
Get-ChildItem (Join-Path $root 'dist') -Filter '*.exe' | ForEach-Object {
    Write-Host ("  安装包: " + $_.FullName + "  (" + [math]::Round($_.Length / 1MB, 1) + " MB)")
}
Write-Host "==============================================="
