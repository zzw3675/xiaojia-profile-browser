@echo off
title Install Shortcut - Xiaojia Profile Browser
cd /d "%~dp0"
echo Adding shortcut to Start Menu and Desktop...
set "XPB_DIR=%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$dir=$env:XPB_DIR.TrimEnd('\'); $name=-join (@(0x5C0F,0x846D,0x591A,0x8D26,0x53F7,0x9694,0x79BB,0x6D4F,0x89C8,0x5668) | ForEach-Object { [char]$_ }); $ws=New-Object -ComObject WScript.Shell; $targets=@([Environment]::GetFolderPath('Programs'), [Environment]::GetFolderPath('Desktop')); foreach($t in $targets){ $lnk=Join-Path $t ($name+'.lnk'); $s=$ws.CreateShortcut($lnk); $s.TargetPath=Join-Path $dir 'start_windows.bat'; $s.WorkingDirectory=$dir; $s.IconLocation=(Join-Path $dir 'icon.ico')+',0'; $s.WindowStyle=7; $s.Description='Xiaojia Profile Browser'; $s.Save(); Write-Host ('Created: '+$lnk) }; Write-Host 'Done. Open Start Menu and search for the app name, or use the Desktop shortcut.'"
echo.
pause
