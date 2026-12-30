@echo off
title UC4_C2Beacon
mode con cols=130 lines=45
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run.ps1"
echo.
pause
