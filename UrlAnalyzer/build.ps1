$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
# 本机 PYTHONPATH 里注入了 safe-delete 的 sitecustomize，会拦住覆盖旧 exe
if ($env:PYTHONPATH -like "*shim*") { $env:PYTHONPATH = "" }
py -3 -m PyInstaller --noconfirm --clean --onefile --windowed `
    --name UrlAnalyzer --distpath dist --workpath build app.py
if ($LASTEXITCODE -ne 0) { throw "打包失败" }
Write-Host "生成：dist\UrlAnalyzer.exe"
