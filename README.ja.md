[English README is here](README.md)

# TriAI - Local AI Security Triage System

**TriAI（トライアイ）** は、ローカルLLM（Ollama + Gemma 4）と静的・動的解析ツール、Google Threat Intelligence (GTI) / VirusTotal API を連携させた Windows 向け自動ファイルトリアージ CLI ツールです。

## 主な機能
- **マルチフォーマット自動判別・連鎖解析 (`triai.py`)**: EML / ZIP / PDF / Office / JS・PS1・BAT / APK（`classes.dex` に本体がなく `assets/` や `res/` などのリソース内に隠蔽された追加 DEX・`.so` ネイティブライブラリ・ペイロードの展開および再帰解析にも対応）/ ELF / PE を自動判別し、ドロップファイルも再帰的にトリアージ
- **静的解析ツール自動連携**: `capa` による機能・MITRE ATT&CK マッピング、`floss` による難読化文字列抽出、`oletools` による Office マクロ解析を自動実行
- **Ghidra ヘッドレス解析 (`analyze_ghidra.py` / `export_decompiled.py`)**: ネイティブバイナリの自動逆コンパイルと AI による挙動解説
- **.NET 逆コンパイル解析 (`analyze_dotnet.py`)**: `ilspycmd` を用いた C# ソースコード抽出と AI 解析
- **動的通信ログ解析 (`analyze_fakenet.py` / `malware_sandbox.wsb`)**: Windows Sandbox + FakeNet-NG で取得した通信や DNS/HTTP ログを AI で要約
- **ワンクリック実行 (`run_triai.bat`)**: 検体ファイルをドラッグ＆ドロップするだけで解析からレポート表示まで自動実行

## セットアップ（自動インストール）

同梱の `setup.ps1` を実行すると、作業フォルダの作成・前提ツール（Python / Ollama / Node.js / .NET SDK）・ライブラリ（`oletools` / `flare-capa` / `flare-floss` / `box-js` / `ilspycmd`）・AIモデルの選択とダウンロード・APIキーの環境変数設定まで自動で行われます。

1. リポジトリフォルダ内で PowerShell を開き、セットアップスクリプトを実行します:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\setup.ps1
   ```
   ※セットアップ実行時に、ご使用の環境（GPU の VRAM 容量など）に合わせてダウンロード・使用するモデルを選択できます（標準環境向けの `gemma4:e4b` や、VRAM 12GB 以上の環境で高精度な解析を行う `gemma4:12b` など）。

2. **外部バイナリツールの配置（必要な場合のみ）**:
   - **Ghidra 12.2**（ネイティブバイナリ逆コンパイル用）: [Ghidra 公式サイト](https://ghidra-sre.org) からダウンロードして `tools\` フォルダに展開し、`analyze_ghidra.py` のパス設定を環境に合わせて指定してください。
   - **FakeNet-NG 3.5 & Windows Sandbox**（動的通信解析用）: Windows の機能から「Windows サンドボックス」を有効化し、[FakeNet-NG](https://github.com) を配置のうえ、`malware_sandbox.wsb` 内の `<HostFolder>` をご自身の `sandbox_in` フォルダパスに書き換えてください。

## 使い方

### 静的・連鎖トリアージ (`triai.py`)
コマンドプロンプトから実行するか、`run_triai.bat` に検体ファイルをドラッグ＆ドロップします。
```cmd
python triai.py <検体ファイルパス>
```
解析完了後、`reports/` フォルダ内に Markdown 形式のトリアージレポートが自動生成されます。

> **抽出されたペイロードの保存:** ドロッパー検体やメール添付ファイル（`.eml`）、圧縮アーカイブ（`.zip`/`.iso`/`.7z`）、リソース内隠蔽型 APK などを解析した際、展開・抽出された2段階目のペイロードやファイルは `extracted_drops/` フォルダ内に自動保存されるため、後から Ghidra での個別解析や Windows サンドボックスでの動的解析にそのまま利用できます。

### 動的通信解析（Windows Sandbox + FakeNet-NG）
隔離された Windows サンドボックス内で FakeNet-NG を動かして通信ログを取得し、`analyze_fakenet.py` で AI 要約を行うことができます。

1. ホストPC側の `sandbox_in` フォルダ（`malware_sandbox.wsb` で指定した共有フォルダ）内に、**FakeNet-NG** と **動的解析したい検体ファイル** を配置します。
2. `malware_sandbox.wsb` をダブルクリックして Windows サンドボックスを起動すると、サンドボックス内の **`C:\sample`** フォルダにそれらのファイルが自動的にマウントされます。
3. サンドボックス内で `C:\sample` を開き、FakeNet-NG を管理者権限で起動したあと、同じフォルダ内の検体ファイルを実行して通信ログを記録します。
4. 記録が完了したら FakeNet-NG を停止し、`C:\sample` 内（ホスト側の `sandbox_in` フォルダと同期）にログファイル（`.pcap` / `.txt` / `.log` など）が保存されたことを確認してサンドボックスを閉じます。
5. ホストPC側で `analyze_fakenet.py` を実行し、取得したログを AI で解析・要約します:
   ```cmd
   python analyze_fakenet.py <FakeNetログファイルのパス>
   ```

## ファイル構成
```text
TriAI/
├── triai.py                 # メインの自動トリアージ・再帰解析スクリプト
├── analyze_ghidra.py        # Ghidra ヘッドレス解析連携スクリプト
├── export_decompiled.py     # Ghidra 用逆コンパイル出力スクリプト
├── analyze_dotnet.py        # .NET バイナリ逆コンパイル・AI解析スクリプト
├── analyze_fakenet.py       # FakeNet-NG 通信ログ AI 要約スクリプト
├── malware_sandbox.wsb      # Windows サンドボックス設定ファイル（sandbox_in を C:\sample にマウント）
├── setup.ps1                # 環境構築・AIモデル自動セットアップスクリプト
├── requirements.txt         # Python 依存ライブラリ一覧
├── run_triai.bat            # ドラッグ＆ドロップで解析を実行するバッチファイル
├── sandbox_in/              # Windows サンドボックス用共有フォルダ（セットアップ時に作成）
├── tools/                   # Ghidra などの外部ツール配置用フォルダ（セットアップ時に作成）
├── extracted_drops/         # ドロッパーやアーカイブから抽出されたペイロードの保存先フォルダ
└── reports/                 # 解析レポート（Markdown）の自動出力先フォルダ
```

## 謝辞（Acknowledgments）
本ツールは以下の優れたオープンソースツールおよびフレームワークを活用しています:
- [CAPA](https://github.com/mandiant/capa), [FLOSS](https://github.com/mandiant/flare-floss), and [FakeNet-NG](https://github.com/mandiant/flare-fakenet-ng) by Mandiant (FLARE)
- [Ghidra](https://ghidra-sre.org) by NSA
- [oletools](https://github.com/decalage2/oletools), [box-js](https://github.com/capacitorset/box-js), and [ILSpy](https://github.com/icsharpcode/ilspy)
- [Ollama](https://ollama.com) & Google Gemma

## 免責事項
本ツールは、教育目的、セキュリティ研究、および許可されたファイル解析のみを目的としています。不審な検体は必ず隔離された環境（仮想マシンや Windows サンドボックスなど）で実行してください。本ツールの使用によって生じたいかなる損害、データ損失、または悪用について、作成者は一切の責任を負いません。

## ライセンス
本プロジェクトは [MIT License](LICENSE) の下で公開されています。

### 無料の VirusTotal API キーで試す（完全オフライン動作にも対応）
有償の Google Threat Intelligence (GTI) ライセンスがなくても、以下の方法で手軽に試すことができます。
- **無料枠での体験**: [VirusTotal Community](https://virustotal.com) で無料アカウントを作成し、発行された Public API キーを環境変数 `GTI_API_KEY` に設定すれば、個人検証・研究目的ですぐに脅威インテリジェンス連携を体験できます（1日500回・1分4回まで）。
- **ファイル非送信＆完全オフライン対応**: `triai.py` が照会するのはファイルのハッシュ値（`SHA256`）と抽出された通信先（ドメイン・IP）のみであり、**検体ファイル本体を VirusTotal や GTI にアップロードすることは一切ありません**。また、`GTI_API_KEY` を未設定のままにすれば、外部通信を一切行わない**完全オフライン環境**（ローカル解析ツール＋Ollama のみ）で動作します。