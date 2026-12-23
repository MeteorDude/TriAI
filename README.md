# Local AI Malware Triage System

ローカルLLM（Ollama + Gemma 4）と静的・動的解析ツール、Google Threat Intelligence (GTI) / VirusTotal API を連携させた Windows 向け自動マルウェアトリアージ CLI ツールです。

## 主な機能
- **マルチフォーマット自動判別・連鎖解析 (`auto_triage.py`)**: EML / ZIP / PDF / Office / JS・PS1・BAT / APK / ELF / PE を自動判別し、ドロップファイルも再帰的にトリアージ
- **静的解析ツール自動連携**: `capa` による機能・MITRE ATT&CK マッピング、`floss` による難読化文字列抽出、`oletools` による Office マクロ解析を自動実行
- **Ghidra ヘッドレス解析 (`analyze_ghidra.py` / `export_decompiled.py`)**: ネイティブバイナリの自動逆コンパイルと AI による挙動解説
- **.NET 逆コンパイル解析 (`analyze_dotnet.py`)**: `ilspycmd` を用いた C# ソースコード抽出と AI 解析
- **動的通信ログ解析 (`analyze_fakenet.py` / `malware_sandbox.wsb`)**: Windows Sandbox + FakeNet-NG の通信ログを AI で要約
- **ワンクリック実行 (`解析実行.bat`)**: 検体ファイルをドラッグ＆ドロップするだけで解析からレポート表示まで自動実行

## 事前準備

### 1. Python 環境とライブラリの導入
**Python 3.12+** をインストールし、依存パッケージを導入します（`oletools` 等が含まれます）。
```cmd
pip install -r requirements.txt
```

### 2. Ollama と Gemma 4 モデルの導入
[Ollama](https://ollama.com) をインストールし、PCのGPU（VRAM）容量に合わせて **どちらか一方** のモデルを取得してください。
- **軽量・高速モデル（VRAM 8GB 以下の環境向け）**:
  ```cmd
  ollama pull gemma4:e4b
  ```
- **高精度モデル（VRAM 12GB 以上の環境向け）**:
  ```cmd
  ollama pull gemma4:12b
  ```
※使用するモデル名は `auto_triage.py` 等の設定箇所に合わせて変更してください。

### 3. 外部解析ツールの導入・配置
解析対象に合わせて必要なツールを導入し、環境変数 `PATH` を通すか、スクリプト内のパス設定に合わせて配置してください。
- **capa / floss**: [Mandiant capa](https://github.com/mandiant/capa) / [Mandiant FLOSS](https://github.com/mandiant/flare-floss) の Windows バイナリを取得して `PATH` に追加
- **box-js**（JS / WSH 解析用）:
  ```cmd
  npm install -g box-js
  ```
- **ilspycmd**（.NET 解析用）:
  ```cmd
  dotnet tool install --global ilspycmd
  ```
- **Ghidra 12.2**（ネイティブバイナリ逆コンパイル用）: 公式サイトからダウンロードして展開し、`analyze_ghidra.py` のパス設定を環境に合わせて指定
- **FakeNet-NG 3.5 & Windows Sandbox**（動的通信解析用）:
  1. Windows の機能から「Windows サンドボックス」を有効化
  2. [FakeNet-NG](https://github.com/mandiant/flare-fakenet-ng) を配置し、`malware_sandbox.wsb` 内の `<HostFolder>` をご自身のフォルダパスに書き換え

### 4. GTI / VirusTotal API キーの設定（任意）
IoC（ハッシュ・IP・ドメイン等）の外部レピュテーション照会を行う場合は、環境変数に API キーを設定します（未設定の場合はローカル解析のみで動作します）。
```cmd
setx GTI_API_KEY "あなたのAPIキー"
```

## 使い方
コマンドプロンプトから実行するか、`解析実行.bat` に検体ファイルをドラッグ＆ドロップします。
```cmd
python auto_triage.py <検体ファイルパス>
```
解析完了後、`reports/` フォルダ内に Markdown 形式のトリアージレポートが自動生成されます。