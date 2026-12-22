@echo off
set PYTHONUTF8=1
set PYTHONIOENCODING=utf-8
cd /d "%~dp0"

if "%~1"=="" (
    echo [ERROR] 解析したいファイルをこのバッチファイルにドラッグ＆ドロップしてください。
    pause
    exit /b 1
)

:loop
if "%~1"=="" goto end
echo [*] Analyzing: "%~nx1"
python auto_triage.py "%~1"
if errorlevel 1 (
    echo [ERROR] Python script exited with an error.
)
shift
goto loop

:end
echo [DONE] All tasks finished. Press any key to close.
pause
