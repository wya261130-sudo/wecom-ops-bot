@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo 正在初始化 Python 虚拟环境与依赖（需要本机已安装 Python 3.11+）...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\setup.ps1"
pause
