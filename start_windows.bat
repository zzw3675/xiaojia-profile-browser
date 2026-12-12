@echo off
title Xiaojia Profile Browser
cd /d "%~dp0"
set PYTHONUTF8=1
if exist "%~dp0python\python.exe" set PYCMD="%~dp0python\python.exe"
if defined PYCMD goto run
where py >nul 2>nul
if not errorlevel 1 set PYCMD=py -3
if defined PYCMD goto run
where python >nul 2>nul
if not errorlevel 1 set PYCMD=python
if defined PYCMD goto run
echo Python not found.
echo Please use the trial package with bundled Python,
echo or install Python 3.9+ from https://www.python.org/downloads/
echo and tick "Add python.exe to PATH" during install.
pause
exit /b 1
:run
echo Starting... the management page will open in your browser.
echo To quit completely, click Exit in the page toolbar,
echo or double-click stop_windows.bat. Closing this window
echo or the page alone does NOT stop the background process.
%PYCMD% "%~dp0app.py"
pause
