@echo off
title UC2_TaiMaDoc
mode con cols=130 lines=45
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run.ps1"
echo.
pause
