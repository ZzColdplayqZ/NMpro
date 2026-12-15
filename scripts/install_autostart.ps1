#Requires -RunAsAdministrator
<#
.SYNOPSIS
    把 网络综合管理系统注册为开机自动启动的计划任务。

.DESCRIPTION
    -Mode Gui     （默认）当前用户登录时自动启动图形界面（管理员权限）。
                  适合“服务器长期保持登录状态”的场景，能随时看到界面。
    -Mode Service 开机即以 SYSTEM 账户后台运行（无界面），适合无人值守。
                  需要看/改界面时，先停掉任务再手动运行。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\install_autostart.ps1
    powershell -ExecutionPolicy Bypass -File .\scripts\install_autostart.ps1 -Mode Service
#>
param(
    [ValidateSet("Gui", "Service")]
    [string]$Mode = "Gui",
    [string]$TaskName = "NMpro"
)

$ErrorActionPreference = "Stop"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $scriptDir
$runPy = Join-Path $root "run.py"

if (-not (Test-Path $runPy)) {
    throw "找不到 run.py：$runPy"
}

function Resolve-Python {
    param([switch]$Windowless)

    $candidates = @()
    $pyLauncher = Join-Path $env:WINDIR "py.exe"
    if (Test-Path $pyLauncher) {
        $exe = & $pyLauncher -3 -c "import sys; print(sys.executable)" 2>$null
        if ($exe) { $candidates += $exe.Trim() }
    }
    foreach ($name in @("python.exe", "pythonw.exe")) {
        $cmd = Get-Command $name -ErrorAction SilentlyContinue
        if ($cmd) { $candidates += $cmd.Source }
    }
    if ($candidates.Count -eq 0) {
        throw "未找到 Python，请先安装 Python 3 并加入 PATH。"
    }

    $python = $candidates[0]
    if ($Windowless) {
        $pythonw = Join-Path (Split-Path -Parent $python) "pythonw.exe"
        if (Test-Path $pythonw) { $python = $pythonw }
    }
    return $python
}

# 先清理同名任务，避免重复
$existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($existing) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
    Write-Host "已移除旧任务：$TaskName"
}

if ($Mode -eq "Gui") {
    $python = Resolve-Python -Windowless
    $action = New-ScheduledTaskAction -Execute $python -Argument "`"$runPy`"" -WorkingDirectory $root
    $trigger = New-ScheduledTaskTrigger -AtLogOn
    $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" `
        -LogonType Interactive -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -StartWhenAvailable -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger `
        -Principal $principal -Settings $settings `
        -Description "网络综合管理系统（图形界面，登录后自动启动）" | Out-Null
    Write-Host ""
    Write-Host "已创建计划任务：$TaskName（模式：图形界面 / 登录后自动启动）"
    Write-Host "  程序：$python"
    Write-Host "  脚本：$runPy"
}
else {
    $python = Resolve-Python
    $action = New-ScheduledTaskAction -Execute $python -Argument "`"$runPy`" --headless" -WorkingDirectory $root
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -StartWhenAvailable -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) `
        -ExecutionTimeLimit ([TimeSpan]::Zero)
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger `
        -Principal $principal -Settings $settings `
        -Description "网络综合管理系统（无界面后台服务，开机自动启动）" | Out-Null
    Write-Host ""
    Write-Host "已创建计划任务：$TaskName（模式：后台服务 / 开机自动启动）"
    Write-Host "  程序：$python"
    Write-Host "  脚本：$runPy --headless"
}

Write-Host ""
Write-Host "立即启动一次： Start-ScheduledTask -TaskName $TaskName"
Write-Host "查看状态：     Get-ScheduledTask -TaskName $TaskName | Get-ScheduledTaskInfo"
Write-Host "卸载：         powershell -File .\scripts\uninstall_autostart.ps1"
Write-Host ""
Write-Host "提示：监听 514 端口需要管理员权限，本任务已配置“最高权限运行”。"
