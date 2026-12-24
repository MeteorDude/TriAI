# setup.ps1 - Local AI Malware Triage System Auto Setup (Bilingual EN / JA)
$ErrorActionPreference = "Continue"

Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host " Local AI Malware Triage System - Auto Setup" -ForegroundColor Cyan
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "Select setup language / セットアップ言語を選択してください:"
Write-Host "  [1] English"
Write-Host "  [2] 日本語 (Japanese)"
$langChoice = Read-Host "Enter number (1 or 2) [default: 1]"
$isJa = ($langChoice -eq "2")

function Msg($en, $ja) { if ($isJa) { return $ja } else { return $en } }

# 1. Create working directories
Write-Host ("`n[1/6] " + (Msg "Creating working directories..." "作業用フォルダを作成しています...")) -ForegroundColor Yellow
$dirs = @("reports", "extracted_drops", "sandbox_in", "sandbox_out", "tools")
foreach ($d in $dirs) {
    if (-not (Test-Path $d)) {
        New-Item -ItemType Directory -Path $d | Out-Null
        Write-Host "  + Created: $d" -ForegroundColor Green
    }
}

# 2. Check and install prerequisites
Write-Host ("`n[2/6] " + (Msg "Checking prerequisite tools..." "前提ツールのインストール状況を確認しています...")) -ForegroundColor Yellow

function Check-And-Install {
    param([string]$Cmd, [string]$WingetId, [string]$Name)
    if (Get-Command $Cmd -ErrorAction SilentlyContinue) {
        Write-Host ("  [OK] " + (Msg "$Name is already installed." "$Name は既にインストールされています。")) -ForegroundColor Green
    } else {
        Write-Host ("  [!] " + (Msg "$Name not found. Installing via winget..." "$Name が見つかりません。winget でインストールを試みます...")) -ForegroundColor Magenta
        winget install --id $WingetId -e --accept-source-agreements --accept-package-agreements
    }
}

$pyCmd = if (Get-Command "python3" -ErrorAction SilentlyContinue) { "python3" } else { "python" }
Check-And-Install -Cmd $pyCmd   -WingetId "Python.Python.3.12"     -Name "Python 3.12"
Check-And-Install -Cmd "ollama" -WingetId "Ollama.Ollama"          -Name "Ollama"
Check-And-Install -Cmd "node"   -WingetId "OpenJS.NodeJS.LTS"      -Name "Node.js (for box-js)"
Check-And-Install -Cmd "dotnet" -WingetId "Microsoft.DotNet.SDK.8" -Name ".NET SDK (for ilspycmd)"

# 3. Install Python dependencies
Write-Host ("`n[3/6] " + (Msg "Installing Python libraries..." "Python ライブラリをインストールしています...")) -ForegroundColor Yellow
$pyExec = if (Get-Command "python3" -ErrorAction SilentlyContinue) { "python3" } else { "python" }
& $pyExec -m pip install --upgrade pip
if (Test-Path "requirements.txt") {
    & $pyExec -m pip install -r requirements.txt
}
& $pyExec -m pip install requests oletools flare-capa flare-floss markdown

# 4. Install external CLI analysis tools
Write-Host ("`n[4/6] " + (Msg "Installing external CLI tools (box-js / ilspycmd)..." "外部解析ツール (box-js / ilspycmd) をインストールしています...")) -ForegroundColor Yellow
if (Get-Command "npm" -ErrorAction SilentlyContinue) {
    npm install -g box-js
}
if (Get-Command "dotnet" -ErrorAction SilentlyContinue) {
    dotnet tool install --global ilspycmd
}

# 5. Select and download Ollama model (Gemma 4)
Write-Host ("`n[5/6] " + (Msg "Select Ollama model to download:" "ダウンロードする Ollama モデルを選択してください:")) -ForegroundColor Yellow
Write-Host ("  1: gemma4:e4b  " + (Msg "(Fast & lightweight / <= 8GB VRAM)" "(軽量・高速 / VRAM 8GB以下向け)")) -ForegroundColor White
Write-Host ("  2: gemma4:12b  " + (Msg "(High accuracy / >= 12GB VRAM)" "(高精度 / VRAM 12GB以上向け)")) -ForegroundColor White
Write-Host ("  3: " + (Msg "Download both" "両方ダウンロード")) -ForegroundColor White
Write-Host ("  4: " + (Msg "Skip" "スキップ")) -ForegroundColor Gray
$choice = Read-Host (Msg "Enter number (1-4)" "番号を入力してください (1-4)")

if (Get-Command "ollama" -ErrorAction SilentlyContinue) {
    switch ($choice) {
        "1" { ollama pull gemma4:e4b }
        "2" { ollama pull gemma4:12b }
        "3" { ollama pull gemma4:e4b; ollama pull gemma4:12b }
        default { Write-Host ("  [-] " + (Msg "Skipped model download." "モデルのダウンロードをスキップしました。")) -ForegroundColor Gray }
    }
} else {
    Write-Host ("  [Warning] " + (Msg "Ollama PATH not updated yet. Restart terminal and run 'ollama pull gemma4:12b'." "Ollama のパスが未反映です。再起動後に 'ollama pull gemma4:12b' 等を実行してください。")) -ForegroundColor Red
}

# 6. Configure GTI / VirusTotal API Key
Write-Host ("`n[6/6] " + (Msg "GTI / VirusTotal API Key Configuration" "GTI / VirusTotal API キーの設定")) -ForegroundColor Yellow
$currentKey = [Environment]::GetEnvironmentVariable("GTI_API_KEY", "User")
if ([string]::IsNullOrEmpty($currentKey)) {
    $inputKey = Read-Host (Msg "Enter your GTI / VirusTotal API Key (Press Enter to skip)" "GTI / VirusTotal API キーを入力してください (スキップする場合は Enter)")
    if (-not [string]::IsNullOrWhiteSpace($inputKey)) {
        [Environment]::SetEnvironmentVariable("GTI_API_KEY", $inputKey, "User")
        Write-Host ("  [OK] " + (Msg "Environment variable GTI_API_KEY has been set." "環境変数 GTI_API_KEY を設定しました。")) -ForegroundColor Green
    } else {
        Write-Host ("  [-] " + (Msg "Skipped. You can set it later via: setx GTI_API_KEY YOUR_KEY" "スキップしました。後から 'setx GTI_API_KEY あなたのキー' で設定できます。")) -ForegroundColor Gray
    }
} else {
    Write-Host ("  [OK] " + (Msg "GTI_API_KEY is already configured." "GTI_API_KEY は既に設定済みです。")) -ForegroundColor Green
}

Write-Host "`n==========================================================" -ForegroundColor Cyan
Write-Host (" " + (Msg "Setup Completed!" "セットアップが完了しました！")) -ForegroundColor Cyan
Write-Host (" " + (Msg "* Download Ghidra 12.2 ZIP from the official site and extract it into 'tools\'." "※Ghidra 12.2 は公式サイトから ZIP をダウンロードし、'tools\' フォルダ内に展開してください。")) -ForegroundColor White
Write-Host (" " + (Msg "* Please open a new terminal window to apply PATH changes." "※PATH を反映させるため、新しいターミナルを開き直してください。")) -ForegroundColor White
Write-Host "==========================================================" -ForegroundColor Cyan
Pause