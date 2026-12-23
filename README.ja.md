[English README is here](README.md)
# Local AI Malware Triage System

ローカルLLM（Ollama + Gemma 4）と静的・動的解析ツール、Google Threat Intelligence (GTI) / VirusTotal API を連携させた Windows 向け自動マルウェアトリアージ CLI ツールです。

## 主な機能
- **マルチフォーマット自動判別・連鎖解析 (`auto_triage.py`)**: EML / ZIP / PDF / Office / JS・PS1・BAT / APK / ELF / PE を自動判別し、ドロップファイルも再帰的にトリアージ
- **静的解析ツール自動連携**: `capa` による機能・MITRE ATT&CK マッピング、`floss` による難読化文字列抽出、`oletools` による Office マクロ解析を自動実行
- **Ghidra ヘッドレス解析 (`analyze_ghidra.py` / `export_decompiled.py`)**: ネイティブバイナリの自動逆コンパイルと AI による挙動解説
- **.NET 逆コンパイル解析 (`analyze_dotnet.py`)**: `ilspycmd` を用いた C# ソースコード抽出と AI 解析
- **動的通信ログ解析 (`analyze_fakenet.py` / `malware_sandbox.wsb`)**: Windows Sandbox + FakeNet-NG の通信ログを AI で要約
- **ワンクリック実行 (`解析実行.bat`)**: 検体ファイルをドラッグ＆ドロップするだけで解析からレポート表示まで自動実行

## セットアップ（自動インストール）

同梱の `setup.ps1` を実行すると、作業フォルダの作成・前提ツール（Python / Ollama / Node.js / .NET SDK）・ライブラリ（`oletools` / `flare-capa` / `flare-floss` / `box-js` / `ilspycmd`）・AIモデルの選択とダウンロード・APIキーの環境変数設定まで自動で行われます。

1. リポジトリフォルダ内で PowerShell を開き、セットアップスクリプトを実行します:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\setup.ps1
   ```
   ※セットアップ実行時に、ご使用の環境（GPU の VRAM 容量など）に合わせてダウンロード・使用するモデルを選択できます（標準環境向けの `gemma4:e4b` や、VRAM 12GB 以上の環境で高精度な解析を行う `gemma4:12b` など）。

2. **外部バイナリツールの配置（必要な場合のみ）**:
   - **Ghidra 12.2**（ネイティブバイナリ逆コンパイル用）: 公式サイトからダウンロードして `tools\` フォルダに展開し、`analyze_ghidra.py` のパス設定を環境に合わせて指定してください。
   - **FakeNet-NG 3.5 & Windows Sandbox**（動的通信解析用）: Windows の機能から「Windows サンドボックス」を有効化し、[FakeNet-NG](https://github.com) を配置のうえ、`malware_sandbox.wsb` 内の `<HostFolder>` をご自身のフォルダパスに書き換えてください。

## 使い方
コマンドプロンプトから実行するか、`解析実行.bat` に検体ファイルをドラッグ＆ドロップします。
```cmd
python auto_triage.py <検体ファイルパス>
```
解析完了後、`reports/` フォルダ内に Markdown 形式のトリアージレポートが自動生成されます。

## 免責事項
本ツールは、教育目的、セキュリティ研究、および許可されたマルウェア解析のみを目的としています。不審な検体は必ず隔離された環境（仮想マシンや Windows サンドボックスなど）で実行してください。本ツールの使用によって生じたいかなる損害、データ損失、または悪用について、作成者は一切の責任を負いません。

## ライセンス
本プロジェクトは [MIT License](LICENSE) の下で公開されています。
