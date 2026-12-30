@echo off
title UC7_HoiAI
mode con cols=130 lines=45
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run.ps1"
echo.
pause
