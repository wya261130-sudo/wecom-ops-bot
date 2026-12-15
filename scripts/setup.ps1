# 一键初始化 Python 虚拟环境与依赖（需本机已安装 Python 3.11+）
$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot

Write-Host "[1/3] 正在检查 Python..." -ForegroundColor Cyan
python --version

if (-not (Test-Path ".venv")) {
    Write-Host "[2/3] 正在创建虚拟环境 .venv..." -ForegroundColor Cyan
    python -m venv .venv
}

Write-Host "[3/3] 正在安装项目依赖..." -ForegroundColor Cyan
.\.venv\Scripts\python.exe -m pip install --upgrade pip -q
.\.venv\Scripts\pip.exe install -e ".[dev]"

if (-not (Test-Path ".env") -and (Test-Path ".env.example")) {
    Copy-Item ".env.example" ".env"
    Write-Host "已生成默认 .env，请启动 GUI 窗口或编辑 .env 填写机器人与模型配置。" -ForegroundColor Yellow
}

Write-Host "`n✅ 初始化完成！运行以下命令启动图形化控制台：" -ForegroundColor Green
Write-Host "   .\.venv\Scripts\python.exe -m wecom_ops_bot.gui" -ForegroundColor Green
