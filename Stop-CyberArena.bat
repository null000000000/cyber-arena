@echo off
title CYBER ARENA - Stop Stack
powershell -ExecutionPolicy Bypass -File "%~dp0scripts\stop-arena.ps1"
echo.
pause
