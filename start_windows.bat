@echo off
chcp 65001 >nul
title 小葭多账号隔离浏览器
cd /d %~dp0
where py >nul 2>nul
if not errorlevel 1 (
  echo 正在启动,管理页会自动打开。关掉这个窗口即退出管理器。
  py -3 app.py
  pause
  exit /b
)
where python >nul 2>nul
if errorlevel 1 (
  echo 没找到 Python,请先到 https://www.python.org/downloads/ 安装 Python 3.9+
  echo 安装时记得勾选 "Add python.exe to PATH"
  pause
  exit /b 1
)
echo 正在启动,管理页会自动打开。关掉这个窗口即退出管理器。
python app.py
pause
