@echo off
rem Windows 11 Infostealer Forensics - launcher
rem -NoProfile : do not load PowerShell profiles (they could be tampered with)
rem -ExecutionPolicy Bypass : applies to this process only; system policy is unchanged
chcp 65001 >nul
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Invoke-InfostealerForensics.ps1" -OpenReport %*
echo.
pause
