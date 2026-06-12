@echo off
chcp 65001 >nul 2>&1
title CableLink IP Finder

echo ============================================
echo   CableLink IP Finder - 网线直连 IP 发现工具
echo ============================================
echo.

:: 检查管理员权限
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo [警告] ARP 扫描需要管理员权限！
    echo 正在请求管理员权限...
    echo.
    powershell -Command "Start-Process cmd -ArgumentList '/c %~f0' -Verb RunAs"
    exit /b
)

echo [信息] 已获取管理员权限
echo.

:: 检查 Python
where python >nul 2>&1
if %errorLevel% neq 0 (
    echo [错误] 未找到 Python，请先安装 Python 3.10+
    echo 下载地址: https://www.python.org/downloads/
    pause
    exit /b 1
)

echo [信息] Python 已找到
python --version
echo.

:: 检查依赖
echo [信息] 检查依赖...
python -c "import psutil" 2>nul
if %errorLevel% neq 0 (
    echo [信息] 安装依赖中...
    pip install -r "%~dp0requirements.txt"
    if %errorLevel% neq 0 (
        echo [错误] 依赖安装失败
        pause
        exit /b 1
    )
)

:: 检查 Npcap (Windows 上 scapy 需要)
echo.
echo [提示] 如果扫描失败，可能需要安装 Npcap
echo   下载地址: https://npcap.com/
echo   安装时勾选 "Install Npcap in WinPcap API-compatible Mode"
echo.

:: 启动程序
echo [信息] 启动 CableLink IP Finder...
echo.
python "%~dp0main.py"

if %errorLevel% neq 0 (
    echo.
    echo [错误] 程序异常退出
    pause
)
