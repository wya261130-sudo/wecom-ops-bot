# 一键打包桌面 GUI 可执行文件（企微运维机器人.exe）
param(
    [string]$OutDir = "$env:USERPROFILE\Desktop"
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot

if (-not (Test-Path ".\.venv\Scripts\pyinstaller.exe")) {
    Write-Host "正在安装 PyInstaller..." -ForegroundColor Cyan
    .\.venv\Scripts\pip.exe install pyinstaller -q
}

Write-Host "正在编译桌面 GUI 可执行文件到：$OutDir" -ForegroundColor Cyan
.\.venv\Scripts\pyinstaller.exe `
    --noconfirm `
    --clean `
    --onefile `
    --windowed `
    --name "企微运维机器人" `
    --paths src `
    --collect-submodules wecom_ops_bot `
    --collect-data docx `
    --distpath "$OutDir" `
    scripts\launcher.py

Write-Host "`n✅ 打包完成：$OutDir\企微运维机器人.exe" -ForegroundColor Green
