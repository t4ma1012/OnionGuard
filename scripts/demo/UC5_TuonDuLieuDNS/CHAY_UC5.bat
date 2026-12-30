@echo off
title UC5_TuonDuLieuDNS
mode con cols=130 lines=45
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run.ps1"
echo.
pause
