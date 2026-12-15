# 注意：本脚本不需要管理员权限。
<#
.SYNOPSIS
    生成增量更新补丁（只包含与上次打包产物相比发生变化的文件）。

.DESCRIPTION
    流程：
      1. 把 dist\NMpro（上次的打包产物）复制一份作为对比基线；
      2. 重新打包程序（调用 scripts\build_installer.ps1）；
      3. 逐个文件对比新旧产物，挑出新增 / 内容变化的文件；
      4. 连同 scripts\apply_patch.ps1 与补丁说明一起压缩成
         dist\patch\NMpro-patch-<版本>-<时间>.zip。

    把 zip 拷到目标机器解压后，用管理员权限执行 apply_patch.ps1 即可完成更新；
    补丁不会触碰安装目录里 data 中的审计数据与 config.json。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File .\scripts\make_patch.ps1
    powershell -ExecutionPolicy Bypass -File .\scripts\make_patch.ps1 -Note "自动识别设备厂商/型号/序列号；移除温度指标"
    powershell -ExecutionPolicy Bypass -File .\scripts\make_patch.ps1 -SkipBuild   # 不重新打包，直接对比现有产物
    powershell -ExecutionPolicy Bypass -File .\scripts\make_patch.ps1 -Full       # 全量补丁
#>
param(
    [string]$Python = "",
    [string]$Version = "",          # 默认取 installer\NMpro.nsi 里的 APP_VERSION
    [string]$Note = "",             # 更新说明，写进补丁说明.txt 与 patch_manifest.json
    [string]$OutDir = "",           # 默认 dist\patch
    [switch]$SkipBuild,             # 不重新打包
    [switch]$Full                   # 强制全量补丁
)

$ErrorActionPreference = "Stop"

$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $scriptDir
Set-Location $root

function Remove-TempDir {
    # 用 .NET 直接删除临时目录：某些环境里 Remove-Item 会走回收站，
    # 目录被占用时会报错，从而把已经生成好的补丁误判为失败。
    param([string]$Path)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return }
    try {
        [System.IO.Directory]::Delete($Path, $true)
    } catch {
        Write-Host ("      临时目录清理失败（可手动删除）：" + $Path) -ForegroundColor Yellow
    }
}

function Resolve-PythonCmd {
    # 优先用 py.exe 启动器，避免用户名含中文导致路径解析出错
    if ($Python) { return @($Python) }
    $pyLauncher = Join-Path $env:WINDIR "py.exe"
    if (Test-Path $pyLauncher) { return @($pyLauncher, "-3") }
    foreach ($name in @("python.exe", "python3.exe")) {
        $cmd = Get-Command $name -ErrorAction SilentlyContinue
        if ($cmd -and $cmd.Source -notlike "*WindowsApps*") { return @($cmd.Source) }
    }
    throw "未找到 Python 3。"
}

if (-not $Version) {
    $nsiPath = Join-Path $root 'installer\NMpro.nsi'
    $hit = Select-String -Path $nsiPath -Pattern '^!define APP_VERSION "([^"]+)"' | Select-Object -First 1
    if ($hit) { $Version = $hit.Matches[0].Groups[1].Value } else { $Version = '0.0.0' }
}
if (-not $OutDir) { $OutDir = Join-Path $root 'dist\patch' }

$appDir = Join-Path $root 'dist\NMpro'
$baseline = Join-Path $root 'dist\_patch_baseline'
# 运行期产生的数据不进补丁
$excludePatterns = @('data\*', 'logs\*', '*.log', 'data_dir.txt', 'config.json', 'patch-backup-*.zip')

Write-Host "版本号  : $Version"
Write-Host "程序目录: $appDir"
Write-Host "输出目录: $OutDir"

# ------------------------------------------------------------ 1) 备份基线
$hasBaseline = Test-Path -LiteralPath (Join-Path $baseline 'NMpro.exe')
if ($SkipBuild -and $hasBaseline -and -not $Full) {
    # 不重新打包时沿用上一次留下的基线，避免把新产物当成基线导致差异为空
    Write-Host ""
    Write-Host "[1/5] -SkipBuild：沿用已有的对比基线。"
} elseif ($hasBaseline -and -not $Full) {
    Remove-TempDir $baseline
    Write-Host ""
    Write-Host "[1/5] 备份上次的打包产物作为对比基线 ..."
    Copy-Item -LiteralPath $appDir -Destination $baseline -Recurse -Force
    foreach ($item in @('data', 'logs', 'config.json', 'data_dir.txt')) {
        Remove-TempDir (Join-Path $baseline $item)
    }
} else {
    Remove-TempDir $baseline
    Write-Host ""
    Write-Host "[1/5] 没有可用的对比基线，本次生成全量补丁。"
    $Full = $true
}

# ------------------------------------------------------------ 2) 重新打包
if (-not $SkipBuild) {
    Write-Host ""
    Write-Host "[2/5] 重新打包程序 ..."
    $buildScript = Join-Path $scriptDir 'build_installer.ps1'
    if ($Python) { & $buildScript -Python $Python } else { & $buildScript }
    if ($LASTEXITCODE -ne 0) { throw "重新打包失败。" }
} else {
    Write-Host ""
    Write-Host "[2/5] 跳过打包（-SkipBuild）。"
}

if (-not (Test-Path -LiteralPath (Join-Path $appDir 'NMpro.exe'))) {
    throw "没有找到 $appDir\NMpro.exe，请先完成打包。"
}

# ------------------------------------------------------------ 3) 对比差异
Write-Host ""
Write-Host "[3/5] 对比文件差异 ..."
$changed = New-Object System.Collections.Generic.List[string]
foreach ($file in (Get-ChildItem -LiteralPath $appDir -Recurse -File -Force)) {
    $relative = $file.FullName.Substring($appDir.Length).TrimStart('\')
    $skip = $false
    foreach ($pattern in $excludePatterns) {
        if ($relative -like $pattern) { $skip = $true; break }
    }
    if ($skip) { continue }

    if ($Full) { $changed.Add($relative); continue }

    $oldPath = Join-Path $baseline $relative
    if (-not (Test-Path -LiteralPath $oldPath)) { $changed.Add($relative); continue }
    if ((Get-Item -LiteralPath $oldPath).Length -ne $file.Length) { $changed.Add($relative); continue }
    $oldHash = (Get-FileHash -LiteralPath $oldPath -Algorithm SHA256).Hash
    $newHash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
    if ($oldHash -ne $newHash) { $changed.Add($relative) }
}

if ($changed.Count -eq 0) {
    Remove-Item -LiteralPath $baseline -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host ""
    Write-Host "本次没有文件发生变化，未生成补丁。" -ForegroundColor Yellow
    exit 0
}
Write-Host ("      发现 " + $changed.Count + " 个新增 / 变化的文件。")

# ------------------------------------------------------------ 4) 组装补丁
Write-Host ""
Write-Host "[4/5] 组装补丁 ..."
$stamp = Get-Date -Format 'yyyyMMdd-HHmm'
$patchName = "NMpro-patch-$Version-$stamp"
$stage = Join-Path $OutDir $patchName
Remove-TempDir $stage
New-Item -ItemType Directory -Path $stage -Force | Out-Null

foreach ($relative in $changed) {
    $dest = Join-Path $stage $relative
    $destDir = Split-Path -Parent $dest
    if (-not (Test-Path -LiteralPath $destDir)) { New-Item -ItemType Directory -Path $destDir -Force | Out-Null }
    Copy-Item -LiteralPath (Join-Path $appDir $relative) -Destination $dest -Force
}

$applyScript = Join-Path $scriptDir 'apply_patch.ps1'
if (-not (Test-Path -LiteralPath $applyScript)) { throw "缺少 $applyScript。" }
Copy-Item -LiteralPath $applyScript -Destination $stage -Force

$builtAt = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
$manifest = [ordered]@{
    name    = 'NMpro'
    version = $Version
    builtAt = $builtAt
    full    = [bool]$Full
    note    = $Note
    files   = @($changed)
}
$manifest | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $stage 'patch_manifest.json') -Encoding UTF8

$typeText = if ($Full) { "全量" } else { "增量（只含变化的文件）" }
$readme = New-Object System.Collections.Generic.List[string]
$readme.Add("网络综合管理系统 - 增量更新补丁")
$readme.Add("版本    ：$Version")
$readme.Add("生成时间：$builtAt")
$readme.Add("补丁类型：$typeText")
if ($Note) { $readme.Add("更新内容：$Note") }
$readme.Add("")
$readme.Add("包含文件（$($changed.Count) 个）：")
foreach ($relative in $changed) { $readme.Add("  - $relative") }
$readme.Add("")
$readme.Add("使用方法：")
$readme.Add("  1. 把本压缩包里的内容解压到任意目录（例如 D:\patch）；")
$readme.Add("  2. 右键 apply_patch.ps1 -> 使用 PowerShell 运行（脚本会自动申请管理员权限）；")
$readme.Add("  3. 脚本会自动停程序、备份旧文件、覆盖新文件，并按原来的方式重启；")
$readme.Add("  4. 手工更新也可以：停掉程序后，把 exe 和 _internal 下的文件按相同相对路径覆盖到安装目录。")
$readme.Add("")
$readme.Add("说明：补丁不会改动安装目录下 data 里的审计数据与 config.json。")
$readme | Set-Content -LiteralPath (Join-Path $stage '补丁说明.txt') -Encoding UTF8

# ------------------------------------------------------------ 5) 压缩
Write-Host ""
Write-Host "[5/5] 压缩补丁包 ..."
$zipPath = Join-Path $OutDir ($patchName + '.zip')
if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }

# 用 .NET 压缩并带重试：刚复制出来的文件偶尔会被杀毒软件短暂占用，
# Compress-Archive 遇到这种情况会直接失败，这里重试几次即可。
Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
$zipOk = $false
for ($try = 1; $try -le 6; $try++) {
    try {
        if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
        [System.IO.Compression.ZipFile]::CreateFromDirectory(
            $stage,
            $zipPath,
            [System.IO.Compression.CompressionLevel]::Optimal,
            $false)
        $zipOk = $true
        break
    } catch {
        if ($try -ge 6) {
            Write-Host ("      压缩失败：" + $_.Exception.Message) -ForegroundColor Red
            Write-Host ("      补丁文件已保留在：" + $stage) -ForegroundColor Yellow
            throw
        }
        Write-Host ("      文件被占用，等待后重试（第 " + $try + " 次）..." ) -ForegroundColor Yellow
        [GC]::Collect() | Out-Null
        [GC]::WaitForPendingFinalizers()
        Start-Sleep -Seconds 2
    }
}
if (-not $zipOk) { throw "压缩补丁包失败。" }
Remove-TempDir $stage
Remove-TempDir $baseline

$size = [math]::Round((Get-Item -LiteralPath $zipPath).Length / 1MB, 2)
Write-Host ""
Write-Host "==============================================="
Write-Host ("  补丁包: " + $zipPath + "  (" + $size + " MB)")
Write-Host ("  文件数: " + $changed.Count)
Write-Host "==============================================="
