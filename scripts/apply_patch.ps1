# 注意：需要管理员权限；脚本会自动申请提权。
<#
.SYNOPSIS
    把增量更新补丁覆盖到已安装的程序目录。

.DESCRIPTION
    把 NMpro-patch-*.zip 解压到任意目录后执行本脚本，它会：
      1. 结束正在运行的程序 / 停止开机自启计划任务；
      2. 把要被覆盖的旧文件备份成 zip（放在安装目录下，便于回退）；
      3. 覆盖补丁里的新文件；
      4. 按原来的方式重新启动程序。

    补丁只包含变化的文件（一般是 NMpro.exe 和 _internal 下的少量文件），
    不会碰安装目录里 data 文件夹中的审计数据与配置。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\apply_patch.ps1
    powershell -ExecutionPolicy Bypass -File .\apply_patch.ps1 -Target "D:\NMpro"
    powershell -ExecutionPolicy Bypass -File .\apply_patch.ps1 -NoRestart
#>
param(
    [string]$Target = "",                       # 安装目录，留空则读注册表 / 默认 Program Files
    [string]$TaskName = "NMpro",       # 开机自启的计划任务名
    [switch]$NoRestart,                         # 覆盖后不自动启动
    [switch]$Force                              # 跳过二次确认
)

$ErrorActionPreference = "Stop"
$exeName = "NMpro.exe"
$sourceDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$skipNames = @("apply_patch.ps1", "patch_manifest.json", "补丁说明.txt", "readme.txt")

function Test-Admin {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    return (New-Object Security.Principal.WindowsPrincipal $identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-Admin)) {
    Write-Host "需要管理员权限，正在申请提权 ..." -ForegroundColor Yellow
    $argList = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", "`"$($MyInvocation.MyCommand.Path)`"")
    if ($Target) { $argList += @("-Target", "`"$Target`"") }
    if ($TaskName) { $argList += @("-TaskName", "`"$TaskName`"") }
    if ($NoRestart) { $argList += "-NoRestart" }
    if ($Force) { $argList += "-Force" }
    Start-Process powershell.exe -Verb RunAs -ArgumentList $argList
    exit 0
}

# ------------------------------------------------------------ 定位安装目录
if (-not $Target) {
    $reg = Get-ItemProperty -Path 'HKLM:\SOFTWARE\NMpro' -Name InstallDir -ErrorAction SilentlyContinue
    if ($reg -and $reg.InstallDir) { $Target = $reg.InstallDir }
}
if (-not $Target) { $Target = Join-Path $env:ProgramFiles 'NMpro' }
$Target = [Environment]::ExpandEnvironmentVariables($Target.TrimEnd('\'))

if (-not (Test-Path -LiteralPath (Join-Path $Target $exeName))) {
    throw "没有在 `"$Target`" 找到 $exeName，请用 -Target 参数指定安装目录。"
}

$sameDir = $false
try {
    $sameDir = ((Resolve-Path -LiteralPath $Target).Path -eq (Resolve-Path -LiteralPath $sourceDir).Path)
} catch { }

Write-Host ""
Write-Host "补丁目录: $sourceDir"
Write-Host "安装目录: $Target"
if ($sameDir) { Write-Host "（补丁已经解压在安装目录里，将直接覆盖并重启）" }

# ------------------------------------------------------------ 收集补丁文件
# 只跳过补丁包 / 备份包本身；base_library.zip 这类运行期资源必须一起覆盖
$files = @(Get-ChildItem -LiteralPath $sourceDir -Recurse -File | Where-Object {
        ($skipNames -notcontains $_.Name) -and
        ($_.Name -notlike "patch-backup-*.zip") -and
        ($_.Name -notlike "NMpro-patch-*.zip")
    })
if ($files.Count -eq 0) { throw "补丁目录里没有可用的文件（请确认已完整解压 zip）。" }

if (-not $Force -and -not $sameDir) {
    Write-Host ""
    Write-Host ("即将用补丁里的 " + $files.Count + " 个文件覆盖安装目录。") -ForegroundColor Cyan
    $answer = Read-Host "继续请按 y，其它任意键取消"
    if ($answer -ne "y" -and $answer -ne "Y") {
        Write-Host "已取消。" -ForegroundColor Yellow
        exit 0
    }
}

# ------------------------------------------------------------ 停止程序
$procName = [IO.Path]::GetFileNameWithoutExtension($exeName)
$wasRunning = $false
$proc = Get-Process -Name $procName -ErrorAction SilentlyContinue
if ($proc) {
    $wasRunning = $true
    Write-Host ""
    Write-Host "正在结束正在运行的程序 ..."
    & taskkill.exe /IM $exeName /F | Out-Null
    Start-Sleep -Seconds 2
}

$taskExists = $false
& schtasks.exe /Query /TN $TaskName > $null 2>&1
if ($LASTEXITCODE -eq 0) {
    $taskExists = $true
    Write-Host "停止计划任务 $TaskName ..."
    & schtasks.exe /End /TN $TaskName | Out-Null
}

# ------------------------------------------------------------ 备份旧文件
$toBackup = @()
foreach ($file in $files) {
    $relative = $file.FullName.Substring($sourceDir.Length).TrimStart('\')
    $dest = Join-Path $Target $relative
    if (Test-Path -LiteralPath $dest) { $toBackup += $dest }
}
if ($toBackup.Count -gt 0) {
    $backup = Join-Path $Target ("patch-backup-" + (Get-Date -Format 'yyyyMMdd-HHmmss') + ".zip")
    Write-Host ""
    Write-Host ("备份 " + $toBackup.Count + " 个旧文件 -> " + $backup)
    Compress-Archive -LiteralPath $toBackup -DestinationPath $backup -Force
}

# ------------------------------------------------------------ 覆盖文件
Write-Host ""
Write-Host "正在覆盖文件 ..."
foreach ($file in $files) {
    $relative = $file.FullName.Substring($sourceDir.Length).TrimStart('\')
    $dest = Join-Path $Target $relative
    $destDir = Split-Path -Parent $dest
    if (-not (Test-Path -LiteralPath $destDir)) {
        New-Item -ItemType Directory -Path $destDir -Force | Out-Null
    }
    Copy-Item -LiteralPath $file.FullName -Destination $dest -Force
    Write-Host ("  + " + $relative)
}

# ------------------------------------------------------------ 重新启动
if (-not $NoRestart) {
    if ($taskExists) {
        & schtasks.exe /Run /TN $TaskName | Out-Null
        Write-Host ""
        Write-Host "已通过计划任务 $TaskName 启动。" -ForegroundColor Green
    } elseif ($wasRunning) {
        Start-Process -FilePath (Join-Path $Target $exeName) -WorkingDirectory $Target
        Write-Host ""
        Write-Host "已重新启动程序。" -ForegroundColor Green
    } else {
        Write-Host ""
        Write-Host "程序原本未运行，未自动启动（需要时请手动打开或启动计划任务）。" -ForegroundColor Yellow
    }
}

Write-Host ""
Write-Host "补丁应用完成。审计数据（data 目录）与配置未被改动。" -ForegroundColor Green
Write-Host "如需回退：用安装目录里最新的 patch-backup-*.zip 覆盖回来即可。"
