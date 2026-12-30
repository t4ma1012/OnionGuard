@echo off
title UC1_DoMatKhauFTP
mode con cols=130 lines=45
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run.ps1"
echo.
pause
