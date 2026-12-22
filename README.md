# Local AI Malware Triage System

ローカルLLM（Ollama + Gemma 4）と静的・動的解析ツール、Google Threat Intelligence (GTI) / VirusTotal API を連携させた Windows 向け自動マルウェアトリアージ CLI ツールです。

## 主な機能
- **マルチフォーマット自動判別・連鎖解析 (`auto_triage.py`)**: EML / ZIP / PDF / Office / JS・PS1・BAT / APK / ELF / PE を自動判別し、ドロップファイルも再帰的にトリアージ
- **Ghidra ヘッドレス解析 (`analyze_ghidra.py` / `export_decompiled.py`)**: ネイティブバイナリの自動逆コンパイルと AI による挙動解説
- **.NET 逆コンパイル解析 (`analyze_dotnet.py`)**: `ilspycmd` を用いた C# ソースコード抽出と AI 解析
- **動的通信ログ解析 (`analyze_fakenet.py`)**: Windows Sandbox + FakeNet-NG の通信ログを AI で要約
- **ワンクリック実行 (`解析実行.bat`)**: 検体ファイルをドラッグ＆ドロップするだけで解析からレポート表示まで自動実行

## 事前準備
1. **Python 3.12+** をインストールし、依存ライブラリを導入:
   ```cmd
   pip install -r requirements.txt
   ```
2. **Ollama** をインストールし、Gemma 4 モデルを取得:
   ```cmd
   ollama pull gemma4:e4b
   ollama pull gemma4:12b
   ```
3. **外部解析ツール**（必要に応じて導入・PATH登録）:
   - `box-js` (`npm install -g box-js`)
   - `ilspycmd` (`dotnet tool install --global ilspycmd`)
   - `Ghidra 12.2` / `FakeNet-NG 3.5`
4. **環境変数**に GTI / VirusTotal API キーを設定:
   ```cmd
   setx GTI_API_KEY "あなたのAPIキー"
   ```

## 使い方
コマンドプロンプトから実行するか、`解析実行.bat` に検体ファイルをドラッグ＆ドロップします。
```cmd
python auto_triage.py <検体ファイルパス>
```