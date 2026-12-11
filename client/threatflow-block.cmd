@echo off
REM Wazuh Active Response tren Windows chi chay duoc .exe/.cmd, goi PowerShell, stdin/stdout duoc ke thua
powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0threatflow-block.ps1"
