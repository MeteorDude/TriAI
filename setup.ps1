# setup.ps1 - Local AI Malware Triage System 自動セットアップスクリプト
$ErrorActionPreference = "Continue"

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host " Local AI Malware Triage System - Auto Setup" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host ""

# 1. 作業用ディレクトリの自動作成
Write-Host "[1/6] 作業用フォルダを作成しています..." -ForegroundColor Yellow
$dirs = @("reports", "extracted_drops", "sandbox_in", "sandbox_out", "tools")
foreach ($d in $dirs) {
    if (-not (Test-Path $d)) {
        New-Item -ItemType Directory -Path $d | Out-Null
        Write-Host "  + Created: $d" -ForegroundColor Green
    }
}

# 2. 前提コマンドの確認 (Python / Ollama / Node.js / .NET SDK)
Write-Host "`n[2/6] 前提ツールのインストール状況を確認しています..." -ForegroundColor Yellow

function Check-And-Install {
    param([string]$Cmd, [string]$WingetId, [string]$Name)
    if (Get-Command $Cmd -ErrorAction SilentlyContinue) {
        Write-Host "  [OK] $Name は既にインストールされています。" -ForegroundColor Green
    } else {
        Write-Host "  [!] $Name が見つかりません。winget でインストールを試みます..." -ForegroundColor Magenta
        winget install --id $WingetId -e --accept-source-agreements --accept-package-agreements
    }
}

Check-And-Install -Cmd "python" -WingetId "Python.Python.3.12" -Name "Python 3.12"
Check-And-Install -Cmd "ollama" -WingetId "Ollama.Ollama" -Name "Ollama"
Check-And-Install -Cmd "node"   -WingetId "OpenJS.NodeJS.LTS" -Name "Node.js (box-js用)"
Check-And-Install -Cmd "dotnet" -WingetId "Microsoft.DotNet.SDK.8" -Name ".NET SDK (ilspycmd用)"

# 3. Python 依存ライブラリのインストール
Write-Host "`n[3/6] Python ライブラリをインストールしています..." -ForegroundColor Yellow
python -m pip install --upgrade pip
if (Test-Path "requirements.txt") {
    pip install -r requirements.txt
}
pip install requests oletools flare-capa flare-floss

# 4. 外部CLI解析ツールのインストール (box-js / ilspycmd)
Write-Host "`n[4/6] 外部解析ツール (box-js / ilspycmd) をインストールしています..." -ForegroundColor Yellow
if (Get-Command "npm" -ErrorAction SilentlyContinue) {
    npm install -g box-js
}
if (Get-Command "dotnet" -ErrorAction SilentlyContinue) {
    dotnet tool install --global ilspycmd
}

# 5. Ollama モデル (Gemma 4) の選択とダウンロード
Write-Host "`n[5/6] ダウンロードする Ollama モデルを選択してください:" -ForegroundColor Yellow
Write-Host "  1: gemma4:e4b  (軽量・高速 / VRAM 8GB以下向け)" -ForegroundColor White
Write-Host "  2: gemma4:12b  (高精度 / VRAM 12GB以上向け)" -ForegroundColor White
Write-Host "  3: 両方ダウンロード" -ForegroundColor White
Write-Host "  4: スキップ" -ForegroundColor Gray
$choice = Read-Host "番号を入力してください (1-4)"

if (Get-Command "ollama" -ErrorAction SilentlyContinue) {
    switch ($choice) {
        "1" { ollama pull gemma4:e4b }
        "2" { ollama pull gemma4:12b }
        "3" { ollama pull gemma4:e4b; ollama pull gemma4:12b }
        default { Write-Host "  [-] モデルのダウンロードをスキップしました。" -ForegroundColor Gray }
    }
} else {
    Write-Host "  [Warning] Ollama のパスが未反映です。再起動後に 'ollama pull gemma4:e4b' 等を実行してください。" -ForegroundColor Red
}

# 6. GTI / VirusTotal API キーの対話式設定
Write-Host "`n[6/6] GTI / VirusTotal API キーの設定" -ForegroundColor Yellow
$currentKey = [Environment]::GetEnvironmentVariable("GTI_API_KEY", "User")
if ([string]::IsNullOrEmpty($currentKey)) {
    $inputKey = Read-Host "GTI / VirusTotal API キーを入力してください (スキップする場合は Enter)"
    if (-not [string]::IsNullOrWhiteSpace($inputKey)) {
        [Environment]::SetEnvironmentVariable("GTI_API_KEY", $inputKey, "User")
        Write-Host "  [OK] 環境変数 GTI_API_KEY を設定しました。" -ForegroundColor Green
    } else {
        Write-Host "  [-] スキップしました。後から 'setx GTI_API_KEY あなたのキー' で設定できます。" -ForegroundColor Gray
    }
} else {
    Write-Host "  [OK] GTI_API_KEY は既に設定済みです。" -ForegroundColor Green
}

Write-Host "`n==========================================================" -ForegroundColor Cyan
Write-Host " セットアップが完了しました！" -ForegroundColor Cyan
Write-Host " ※Ghidra 12.2 は公式サイトから ZIP をダウンロードし、" -ForegroundColor White
Write-Host "   'tools\' フォルダ内に展開してパスを設定してください。" -ForegroundColor White
Write-Host " ※PATH を反映させるため、新しいターミナルを開き直してください。" -ForegroundColor White
Write-Host "==========================================================" -ForegroundColor Cyan
Pause