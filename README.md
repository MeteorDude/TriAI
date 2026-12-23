[日本語版 README はこちら](README.ja.md)

# Local AI Malware Triage System

An automated malware triage CLI tool for Windows that integrates local LLMs (Ollama + Gemma 4), static and dynamic analysis tools, and the Google Threat Intelligence (GTI) / VirusTotal API.

## Key Features
- **Multi-Format Detection & Chained Analysis (`auto_triage.py`)**: Automatically identifies EML, ZIP, PDF, Office, JS/PS1/BAT, APK, ELF, and PE files, and recursively triages dropped payloads.
- **Automated Static Analysis Integration**: Automatically executes `capa` for capability and MITRE ATT&CK mapping, `floss` for deobfuscated string extraction, and `oletools` for Office macro analysis.
- **Ghidra Headless Analysis (`analyze_ghidra.py` / `export_decompiled.py`)**: Performs automated decompilation of native binaries and provides AI-driven behavioral explanations.
- **.NET Decompilation Analysis (`analyze_dotnet.py`)**: Extracts C# source code using `ilspycmd` and analyzes it with a local LLM.
- **Dynamic Network Log Analysis (`analyze_fakenet.py` / `malware_sandbox.wsb`)**: Summarizes network traffic captured via Windows Sandbox + FakeNet-NG using AI.
- **One-Click Execution (`解析実行.bat`)**: Simply drag and drop a sample file onto the batch script to automate the entire workflow from analysis to report generation.

## Setup (Automated Installation)

Running the included `setup.ps1` script automatically creates working directories, installs prerequisites (Python, Ollama, Node.js, .NET SDK) and analysis libraries (`oletools`, `flare-capa`, `flare-floss`, `box-js`, `ilspycmd`), pulls the AI model (`gemma4:e4b`), and configures environment variables for API keys.

1. Open PowerShell inside the repository folder and run the setup script:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\setup.ps1
   ```
   > **Note:** If you have 12GB or more of VRAM and want higher-accuracy analysis, you can pull a larger model by running `ollama pull gemma4:12b` and updating the model configuration in `auto_triage.py` and related scripts.

2. **External Binary Tools Setup (Optional)**:
   - **Ghidra 12.2** (for native binary decompilation): Download it from the official website, extract it into the `tools\` directory, and update the Ghidra path in `analyze_ghidra.py` to match your environment.
   - **FakeNet-NG 3.5 & Windows Sandbox** (for dynamic traffic analysis): Enable **Windows Sandbox** via Windows Features, place [FakeNet-NG](https://github.com) in your environment, and update `<HostFolder>` inside `malware_sandbox.wsb` to point to your local directory.

## Usage
Run the tool from the Command Prompt, or drag and drop a sample file onto `解析実行.bat`:
```cmd
python auto_triage.py <path_to_sample>
```
Once the analysis completes, a Markdown triage report is automatically generated inside the `reports/` directory.

## Disclaimer
This tool is intended strictly for educational purposes, security research, and authorized malware analysis. Do not run suspicious samples outside of an isolated environment (such as a virtual machine or Windows Sandbox). The author assumes no responsibility or liability for any damage, data loss, or misuse resulting from the use of this tool.

## License
This project is licensed under the [MIT License](LICENSE).
