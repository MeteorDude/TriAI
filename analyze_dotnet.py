import os
import re
import sys
import json
import shutil
import hashlib
import tempfile
import subprocess
import requests
from pathlib import Path
from datetime import datetime

# ==========================================
# 設定定数
# ==========================================
BASE_DIR = Path(__file__).resolve().parent
REPORTS_DIR = BASE_DIR / "reports"
ILSPY_CMD = "ilspycmd"  # PATHが通っていない場合はフルパスを指定

OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL_NAME = "gemma4:12b"

# .NET マルウェアで注目すべき危険なAPI・クラス・キーワード
DOTNET_RISK_KEYWORDS = [
    "WebClient", "HttpClient", "HttpWebRequest", "DownloadString", "DownloadData", "DownloadFile",
    "Process.Start", "ProcessStartInfo", "Assembly.Load", "AppDomain", "Invoke",
    "FromBase64String", "Aes", "Rijndael", "RC2", "TripleDES", "Xor",
    "Registry", "CurrentUser", "LocalMachine", "CreateSubKey", "SetValue",
    "DllImport", "VirtualAlloc", "WriteProcessMemory", "CreateRemoteThread",
    "StreamWriter", "TcpClient", "UdpClient", "Socket", "SmtpClient",
    "GetFolderPath", "Environment.SpecialFolder", "Mutex"
]

def calculate_sha256(file_path: Path) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def run_ilspy_decompile(binary_path: Path) -> tuple[str, str]:
    """ilspycmd で C# プロジェクト一式へ逆コンパイルし、全ソースと重要コード抜粋を返す"""
    temp_dir = Path(tempfile.mkdtemp(prefix="ilspy_triage_"))
    try:
        # -p: プロジェクト形式(.csproj + .cs群)として出力
        cmd = [ILSPY_CMD, "-p", "-o", str(temp_dir), str(binary_path)]
        print("[*] ILSpy (ilspycmd) で C# ソースコードへ逆コンパイル中...")
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120
        )

        cs_files = sorted(temp_dir.rglob("*.cs"))
        if not cs_files:
            err_msg = (proc.stderr or proc.stdout).strip()
            raise RuntimeError(
                f"C# ソースコードが生成されませんでした（.NET 以外のバイナリ、または強力なパッカーで保護されています）。\n"
                f"詳細: {err_msg[:500]}"
            )

        all_code_blocks = []
        scored_files = []

        for cs in cs_files:
            # アセンブリ情報などの自動生成ファイルは優先度を下げる
            if cs.name in ("AssemblyInfo.cs", "Resources.Designer.cs", "Settings.Designer.cs"):
                continue
            code = cs.read_text(encoding="utf-8", errors="replace")
            all_code_blocks.append(f"// ===== File: {cs.name} =====\n{code}")

            score = sum(1 for kw in DOTNET_RISK_KEYWORDS if kw in code)
            if "Main(" in code:
                score += 5
            scored_files.append((score, cs.name, code))

        # 危険APIのヒット数が高いファイル順に並べ替え
        scored_files.sort(key=lambda x: x[0], reverse=True)

        summary_blocks = [
            f"=== ILSpy 自動逆コンパイル抽出結果 (検出 .cs ファイル数: {len(cs_files)}) ===\n"
        ]
        for score, fname, code in scored_files[:8]:
            summary_blocks.append(
                f"--------------------------------------------------\n"
                f"ファイル名: {fname} (危険キーワードスコア: {score})\n"
                f"--------------------------------------------------\n"
                f"{code[:2000]}\n"
            )

        full_cs_dump = "\n\n".join(all_code_blocks)
        ai_target_code = "\n".join(summary_blocks)
        return full_cs_dump, ai_target_code

    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)

def ask_gemma_dotnet(file_name: str, file_hash: str, cs_code: str) -> str:
    """Gemma 4 に逆コンパイルされた C# コードを解析させる"""
    prompt = f"""
あなたは経験豊富な .NET / C# マルウェア解析エンジニアです。ILSpy によって逆コンパイルされた C# ソースコードを分析し、このプログラムの悪性機能・処理フロー・難読化手法を日本語で分かりやすく解説してください。

【重要ルール】
- 冗長な前置きや挨拶は省き、すぐ本題から書き始めてください。
- クラス名・メソッド名・使用されている .NET API（WebClient, Process.Start, Assembly.Load, FromBase64String 等）を根拠として明示してください。
- クラス名やメソッド名が意味不明な文字列（ConfuserEx や Reactor 等による難読化）になっている場合は、その旨も指摘してください。

【出力フォーマット】
### 1. .NET コード解析の結論
- **判定:** （悪性バイナリ / 不審・要詳細解析 / 正規ツールの可能性）
- **プログラムの正体・目的:** （ローダー、インジェクター、情報窃取型（Stealer）、RATなど3行以内で要約）

### 2. 主要クラス・メソッドの処理フロー解説
（`Main` メソッドやスコアの高いクラスごとに、どのような順序で何を実行しているかを箇条書きで解説）

### 3. 検知された危険な挙動・回避技術
（外部からのペイロードダウンロード、メモリ上でのアセンブリ動的ロード `Assembly.Load`、Base64/AES復号、P/InvokeによるネイティブAPI呼び出し、永続化など）

### 4. コード内から読み取れる指標（IoC・痕跡）
（ハードコードされたURL、IP、暗号化キー、保存先ファイルパス、レジストリキー、ミューテックス名などがあれば列挙）

=== 検体情報 ===
ファイル名: {file_name}
SHA256: {file_hash}

=== ILSpy 逆コンパイル C# コード（重要ファイル抜粋） ===
{cs_code[:5500]}
"""

    payload = {
        "model": MODEL_NAME,
        "prompt": prompt,
        "stream": True,
        "options": {
            "num_ctx": 8192,
            "num_predict": -1,
            "temperature": 0.1
        }
    }

    print("\n--- AI レポート出力中（ストリーミング） ---")
    full_response = []
    with requests.post(OLLAMA_URL, json=payload, stream=True, timeout=(30, 600)) as res:
        res.raise_for_status()
        for line in res.iter_lines(decode_unicode=True):
            if not line:
                continue
            chunk = json.loads(line)
            token = chunk.get("response", "")
            print(token, end="", flush=True)
            full_response.append(token)
            if chunk.get("done"):
                break
    print("\n-------------------------------------------\n")
    return "".join(full_response).strip()

def main():
    if len(sys.argv) < 2:
        print("使い方: python analyze_dotnet.py <検体バイナリ(.exe/.dll)>")
        sys.exit(1)

    target = Path(sys.argv[1].strip().strip('"'))
    if not target.exists():
        print(f"[ERROR] ファイルが見つかりません: {target}")
        sys.exit(1)

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    file_hash = calculate_sha256(target)

    print("=================================================================")
    print(f"[*] .NET (ILSpy) 自動逆コンパイル＆AIコード解析 ({MODEL_NAME})")
    print(f"[*] 対象ファイル : {target.name}")
    print(f"[*] SHA256       : {file_hash}")
    print("=================================================================")

    try:
        full_cs_dump, ai_target_code = run_ilspy_decompile(target)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_stem = target.stem[:30]

        # 全 C# ソースコードも確認用に保存（dnSpy等で後から追う際にも便利）
        raw_cs_file = REPORTS_DIR / f"dotnet_code_{safe_stem}_{timestamp}.cs.txt"
        raw_cs_file.write_text(full_cs_dump, encoding="utf-8")
        print(f"[*] 逆コンパイル C# 生コード保存: {raw_cs_file.name}")

        print(f"[*] ローカルAI ({MODEL_NAME}) で C# コードを解析中...")
        report_md = ask_gemma_dotnet(target.name, file_hash, ai_target_code)

        report_file = REPORTS_DIR / f"dotnet_report_{safe_stem}_{timestamp}.md"
        full_report = (
            f"# .NET (ILSpy) 逆コンパイル・コード解析レポート\n\n"
            f"- **解析日時:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
            f"- **対象ファイル:** `{target.name}`\n"
            f"- **SHA256:** `{file_hash}`\n"
            f"- **逆コンパイル生コード:** `{raw_cs_file.name}`\n\n---\n\n"
            f"{report_md}\n"
        )

        total_cs_len = len(full_cs_dump)
        sent_cs_len = min(len(ai_target_code), 5500)
        cs_cov = (sent_cs_len / total_cs_len * 100) if total_cs_len > 0 else 100.0
        cov_line = f"- **C# 全体コード解析カバー率:** **{cs_cov:.1f}%** （AI送信: `{sent_cs_len:,}` 文字 / 全体生コード: `{total_cs_len:,}` 文字）\n"

        report_file.write_text(full_report, encoding="utf-8")

        print("=================================================================")
        print(f"[*] レポート保存完了: {report_file}")

    except Exception as e:
        print(f"[ERROR] {e}")

if __name__ == "__main__":
    main()
