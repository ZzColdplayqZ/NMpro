#Requires -RunAsAdministrator
<#
.SYNOPSIS
    为“已安装版”的 NMpro.exe 注册开机自启计划任务。
    安装程序会自动调用本脚本；也可以手动执行。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File register_autostart.ps1 -Mode Service
    powershell -ExecutionPolicy Bypass -File register_autostart.ps1 -Mode Gui
#>
param(
    [string]$ExePath = "",
    [ValidateSet("Gui", "Service")]
    [string]$Mode = "Service",
    [string]$TaskName = "NMpro"
)

$ErrorActionPreference = "Stop"

if (-not $ExePath) {
    $scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
    $ExePath = Join-Path (Split-Path -Parent $scriptDir) "NMpro.exe"
}

if (-not (Test-Path $ExePath)) {
    throw "找不到程序文件：$ExePath"
}

$ExePath = (Resolve-Path $ExePath).Path

$existing = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if ($existing) {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
}

if ($Mode -eq "Service") {
    $action = New-ScheduledTaskAction -Execute $ExePath -Argument "--headless" `
        -WorkingDirectory (Split-Path -Parent $ExePath)
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -StartWhenAvailable -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) `
        -ExecutionTimeLimit ([TimeSpan]::Zero)
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger `
        -Principal $principal -Settings $settings `
        -Description "网络综合管理系统（后台服务，开机自动启动）" | Out-Null
    Write-Host "已注册开机自启（后台服务模式）：$TaskName"
}
else {
    $action = New-ScheduledTaskAction -Execute $ExePath -WorkingDirectory (Split-Path -Parent $ExePath)
    $trigger = New-ScheduledTaskTrigger -AtLogOn
    $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" `
        -LogonType Interactive -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -StartWhenAvailable -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger `
        -Principal $principal -Settings $settings `
        -Description "网络综合管理系统（图形界面，登录后自动启动）" | Out-Null
    Write-Host "已注册开机自启（图形界面模式）：$TaskName"
}

Write-Host "  程序：$ExePath"
