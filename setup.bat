@echo off
chcp 65001 > nul
echo Starting setup...
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup.ps1"