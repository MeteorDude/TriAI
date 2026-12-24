[日本語版 README はこちら](README.ja.md)

# TriAI - Local AI Security Triage System

**TriAI** is an automated file triage CLI tool for Windows that integrates local LLMs (Ollama + Gemma 4), static and dynamic analysis tools, and the Google Threat Intelligence (GTI) / VirusTotal API.

## Key Features
- **Multi-Format Detection & Chained Analysis (`triai.py`)**: Automatically identifies EML, ZIP, PDF, Office, JS/PS1/BAT, APK (including hidden payloads, secondary DEX, and `.so` native libraries embedded inside `assets/` or `res/` resources when `classes.dex` is clean), ELF, and PE files, and recursively triages dropped payloads.
- **Automated Static Analysis Integration**: Automatically executes `capa` for capability and MITRE ATT&CK mapping, `floss` for deobfuscated string extraction, and `oletools` for Office macro analysis.
- **Ghidra Headless Analysis (`analyze_ghidra.py` / `export_decompiled.py`)**: Performs automated decompilation of native binaries and provides AI-driven behavioral explanations.
- **.NET Decompilation Analysis (`analyze_dotnet.py`)**: Extracts C# source code using `ilspycmd` and analyzes it with a local LLM.
- **Dynamic Network Log Analysis (`analyze_fakenet.py` / `malware_sandbox.wsb`)**: Captures network traffic inside Windows Sandbox using FakeNet-NG and summarizes DNS/HTTP logs with AI.
- **One-Click Execution (`run_triai.bat`)**: Simply drag and drop a file onto the batch script to automate the entire workflow from analysis to report generation.

## Setup (Automated Installation)

Running the included `setup.ps1` script automatically creates working directories, installs prerequisites (Python, Ollama, Node.js, .NET SDK) and analysis libraries (`oletools`, `flare-capa`, `flare-floss`, `box-js`, `ilspycmd`), lets you select and pull an AI model (such as `gemma4:e4b` or `gemma4:12b` based on your GPU VRAM), and configures environment variables for API keys.

1. Open PowerShell inside the repository folder and run the setup script:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\setup.ps1
   ```
   > **Note:** During setup, you can choose the LLM model that best fits your hardware (e.g., `gemma4:e4b` for standard environments, or `gemma4:12b` for higher-accuracy analysis on GPUs with 12GB+ VRAM).

2. **External Binary Tools Setup (Optional)**:
   - **Ghidra 12.2** (for native binary decompilation): Download it from the [official Ghidra website](https://ghidra-sre.org), extract it into the `tools\` directory, and update the Ghidra path in `analyze_ghidra.py` to match your environment.
   - **FakeNet-NG 3.5 & Windows Sandbox** (for dynamic traffic analysis): Enable **Windows Sandbox** via Windows Features, download [FakeNet-NG](https://github.com), and update `<HostFolder>` inside `malware_sandbox.wsb` to point to your local `sandbox_in` directory.

## Usage

### Static & Chained Triage (`triai.py`)
Run the tool from the Command Prompt, or drag and drop a sample file onto `run_triai.bat`:
```cmd
python triai.py <path_to_sample> [--lang en|ja]
```
Once the analysis completes, a Markdown triage report is automatically generated inside the `reports/` directory.

> **Extracted Payloads & Artifacts:** When analyzing droppers, email attachments (`.eml`), archives (`.zip`/`.iso`/`.7z`), or packed APKs, all extracted second-stage payloads and embedded files are automatically saved inside the `extracted_drops/` directory for further manual inspection or dynamic analysis in Windows Sandbox.

### Dynamic Network Analysis (Windows Sandbox + FakeNet-NG)
You can safely capture network traffic inside an isolated Windows Sandbox environment using FakeNet-NG and analyze the logs with `analyze_fakenet.py`:

1. Place **FakeNet-NG** and the **target sample** inside your host machine's `sandbox_in` folder (configured in `malware_sandbox.wsb`).
2. Double-click `malware_sandbox.wsb` to launch Windows Sandbox. The contents of `sandbox_in` will be automatically mounted at `C:\sample` inside the sandbox.
3. Inside Windows Sandbox, open `C:\sample`, start FakeNet-NG as Administrator, and then execute the target sample to capture network communications and DNS/HTTP requests.
4. Once finished, stop FakeNet-NG so the captured logs (`.pcap` / `.txt` / `.log`) are saved inside `C:\sample` (which syncs directly to your host's `sandbox_in` folder), then close Windows Sandbox.
5. On the host machine, run `analyze_fakenet.py` against the captured log file to generate an AI summary:
   ```cmd
   python analyze_fakenet.py <path_to_fakenet_log>
   ```

## Directory Structure
```text
TriAI/
├── triai.py                 # Main automated triage & recursive analysis script
├── analyze_ghidra.py        # Ghidra headless analysis wrapper
├── export_decompiled.py     # Ghidra Jython script for decompilation export
├── analyze_dotnet.py        # .NET binary decompilation & AI analysis
├── analyze_fakenet.py       # FakeNet-NG network log AI summarizer
├── malware_sandbox.wsb      # Windows Sandbox configuration (mounts sandbox_in to C:\sample)
├── setup.ps1                # Automated environment & model setup script
├── requirements.txt         # Python dependencies
├── run_triai.bat            # One-click drag-and-drop execution batch file
├── sandbox_in/              # Shared host folder for Windows Sandbox (create on setup)
├── tools/                   # Directory for external binaries like Ghidra (create on setup)
├── extracted_drops          # Output directory for extracted payloads and dropped files 
└── reports/                 # Output directory for generated Markdown reports
```

## Acknowledgments
This project leverages the following open-source tools and frameworks:
- [CAPA](https://github.com/mandiant/capa), [FLOSS](https://github.com/mandiant/flare-floss), and [FakeNet-NG](https://github.com/mandiant/flare-fakenet-ng) by Mandiant (FLARE)
- [Ghidra](https://ghidra-sre.org) by NSA
- [oletools](https://github.com/decalage2/oletools), [box-js](https://github.com/capacitorset/box-js), and [ILSpy](https://github.com/icsharpcode/ilspy)
- [Ollama](https://ollama.com) & Google Gemma

## Disclaimer
This tool is intended strictly for educational purposes, security research, and authorized file analysis. Do not run suspicious files outside of an isolated environment (such as a virtual machine or Windows Sandbox). The author assumes no responsibility or liability for any damage, data loss, or misuse resulting from the use of this tool.

## License
This project is licensed under the [MIT License](LICENSE).


### Try It for Free with a VirusTotal Public API Key
You do not need a paid Google Threat Intelligence (GTI) enterprise license to try this tool:
- **Free Option**: Register a free account on [VirusTotal Community](https://virustotal.com) and set your Public API key to `GTI_API_KEY` (up to 500 lookups/day, 4 requests/min for personal/research use).
- **Privacy Safe**: `triai.py` only queries file hashes (`SHA256`) and extracted domains/IPs. **It never uploads your sample files** to VirusTotal or GTI. If `GTI_API_KEY` is omitted, the tool runs 100% offline using only local analysis tools and Ollama.

### 無料の VirusTotal API キーで試す（完全オフライン動作にも対応）
有償の Google Threat Intelligence (GTI) ライセンスがなくても、以下の方法で手軽に試すことができます。
- **無料枠での体験**: [VirusTotal Community](https://virustotal.com) で無料アカウントを作成し、発行された Public API キーを環境変数 `GTI_API_KEY` に設定すれば、個人検証・研究目的ですぐに脅威インテリジェンス連携を体験できます（1日500回・1分4回まで）。
- **ファイル非送信＆完全オフライン対応**: `triai.py` が照会するのはファイルのハッシュ値（`SHA256`）と抽出された通信先（ドメイン・IP）のみであり、**検体ファイル本体を VirusTotal や GTI にアップロードすることは一切ありません**。また、`GTI_API_KEY` を未設定のままにすれば、外部通信を一切行わない**完全オフライン環境**（ローカル解析ツール＋Ollama のみ）で動作します。