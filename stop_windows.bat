@echo off
title Stop Xiaojia Profile Browser
cd /d "%~dp0"
echo Stopping Xiaojia Profile Browser processes in this folder...
echo (Only python/sing-box/xray running from this folder are stopped;
echo  your other Python programs are not touched.)
set "XPB_DIR=%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -Command "$dir=$env:XPB_DIR.TrimEnd('\'); $names=@('python.exe','pythonw.exe','sing-box.exe','xray.exe'); $procs=Get-CimInstance Win32_Process | Where-Object { $names -contains $_.Name -and (($_.ExecutablePath -and $_.ExecutablePath.StartsWith($dir,[System.StringComparison]::OrdinalIgnoreCase)) -or ($_.CommandLine -and $_.CommandLine.IndexOf($dir,[System.StringComparison]::OrdinalIgnoreCase) -ge 0 -and $_.CommandLine -match 'app\.py')) }; if(-not $procs){ Write-Host 'Nothing running from this folder. Already stopped.' } else { foreach($p in $procs){ Write-Host ('Stopping '+$p.Name+' (PID '+$p.ProcessId+')'); Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }; Start-Sleep -Milliseconds 800; Write-Host 'Done. Files are released; you can overwrite with the new version now.' }"
echo.
pause
