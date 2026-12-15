<#
用系统 SChannel（Windows 自带 curl.exe）走一遍完整 portal 认证，
用来验证 C++/WinHTTP 侧不会在 TLS 版本、cipher 或自签证书上卡住。
curl.exe 是 schannel 后端，和 WinHTTP 用同一套系统 TLS 实现。

  -WithLogoff  先下线再认证（会短暂断网 1~2 秒），能拿到「认证成功」页
  不带该开关  只在当前状态下提交一次（幂等，无风险），通常拿到「用户在线」页

用法:
  powershell -ExecutionPolicy Bypass -File portal_verify_schannel.ps1 -User test01 -Password test01 -WithLogoff
#>
param(
    [string]$Server = "https://10.20.0.1/portal/",
    [string]$User = "test01",
    [string]$Password = "",
    [switch]$WithLogoff
)

$ErrorActionPreference = "Continue"
$logon = $Server.TrimEnd("/") + "/logon.cgi"
$gbk = [System.Text.Encoding]::GetEncoding("GB2312")

function Invoke-PortalPost {
    param([string]$Body)
    $tmp = [System.IO.Path]::GetTempFileName()
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $code = & curl.exe -k -sS --max-time 15 -X POST $logon `
        -H "Referer: $Server" `
        -H ("Origin: " + $Server.TrimEnd("/")) `
        -H "Content-Type: application/x-www-form-urlencoded" `
        --data $Body -o $tmp -w "%{http_code}" 2>$null
    $sw.Stop()
    $html = [System.IO.File]::ReadAllText($tmp, $gbk)
    Remove-Item $tmp -Force -ErrorAction SilentlyContinue

    $title = if ($html -match "<title>(.*?)</title>") { $Matches[1].Trim() } else { "(无 title)" }
    $mark = if ($html -match "恭喜！您已登录成功") { "认证成功" }
            elseif ($html -match "您现在处于在线状态") { "用户在线" }
            elseif ($html -match "登录失败！请重试") { "上线失败" }
            elseif ($html -match "您已成功下线") { "下线成功" }
            else { "未知" }

    Write-Host ("  HTTP={0}  页面={1}  字符数={2}  耗时={3}ms  判定={4}" -f `
        $code, $title, $html.Length, $sw.ElapsedMilliseconds, $mark)
    return $mark
}

function Test-Internet {
    try {
        $c = New-Object System.Net.Sockets.TcpClient
        $c.Connect("www.baidu.com", 443)
        $c.Close()
        return $true
    } catch { return $false }
}

Write-Output "portal 连通测试（SChannel / curl.exe）  目标=$logon"
Write-Output ("[联网] 开始前 外网可达={0}" -f (Test-Internet))

if ($WithLogoff) {
    Write-Output "[1] 下线"
    $null = Invoke-PortalPost "PtButton=Logoff"
    Start-Sleep -Milliseconds 400
    Write-Output ("[联网] 下线后 外网可达={0}" -f (Test-Internet))
}

Write-Output "[2] 提交认证（账号=$User）"
$r = Invoke-PortalPost "PtUser=$User&PtPwd=$Password&PtButton=Logon"

if ($WithLogoff -and $r -ne "认证成功" -and $r -ne "用户在线") {
    Write-Output "[3] 未回到在线，1 秒后重试一次"
    Start-Sleep -Seconds 1
    $r = Invoke-PortalPost "PtUser=$User&PtPwd=$Password&PtButton=Logon"
}

Start-Sleep -Milliseconds 300
Write-Output ("[联网] 结束后 外网可达={0}" -f (Test-Internet))
Write-Output ("== 结论: {0} ==" -f $r)
