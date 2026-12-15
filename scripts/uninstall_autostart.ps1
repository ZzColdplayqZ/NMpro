#Requires -RunAsAdministrator
<#
.SYNOPSIS
    移除 网络综合管理系统的开机自启计划任务。
#>
param(
    [string]$TaskName = "NMpro"
)

$ErrorActionPreference = "Stop"

$task = Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
if (-not $task) {
    Write-Host "未找到计划任务：$TaskName（无需清理）"
    exit 0
}

try {
    Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
} catch {
    # 任务未在运行时忽略
}

Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
Write-Host "已删除计划任务：$TaskName"
Write-Host "注意：程序本身的 data 目录（数据库和配置）不会被删除。"
