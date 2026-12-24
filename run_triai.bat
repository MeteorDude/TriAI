@echo off
chcp 65001 > nul
cd /d "%~dp0"

if "%~1"=="" (
    echo [Error] Please drag and drop a target file onto run_triai.bat.
    echo [エラー] 解析対象のファイルを run_triai.bat にドラッグ＆ドロップしてください。
    pause
    exit /b 1
)

echo ==================================================
echo   TriAI - Local AI Malware Triage System
echo ==================================================
echo Select output language / 出力言語を選択してください:
echo   [1] English
echo   [2] 日本語 (Japanese)
set /p LANG_CHOICE="Enter number (1 or 2) [default: 1]: "

if "%LANG_CHOICE%"=="2" (
    set "TRIAI_LANG=ja"
    echo.
    echo [+] 日本語モードで解析を開始します...
) else (
    set "TRIAI_LANG=en"
    echo.
    echo [+] Starting triage in English mode...
)

where python3 >nul 2>nul
if %errorlevel%==0 (
    python3 triai.py "%~1" --lang %TRIAI_LANG%
) else (
    python triai.py "%~1" --lang %TRIAI_LANG%
)

echo.
if "%TRIAI_LANG%"=="ja" (
    echo [+] 解析が完了しました。
) else (
    echo [+] Triage completed.
)
pause
exit /b 0