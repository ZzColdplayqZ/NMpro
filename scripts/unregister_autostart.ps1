#Requires -RunAsAdministrator
<#
.SYNOPSIS
    移除 NMpro 的开机自启计划任务（安装程序卸载时自动调用）。
#>
param(
    [string]$TaskName = "NMpro"
)

$task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if (-not $task) {
    Write-Host "未找到计划任务：$TaskName"
    exit 0
}

Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
Write-Host "已移除计划任务：$TaskName"
