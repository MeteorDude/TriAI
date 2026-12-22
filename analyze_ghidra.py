import os
import sys
import shutil
import hashlib
import tempfile
import subprocess
import requests
import json
from pathlib import Path
from datetime import datetime

# ==========================================
# 設定定数
# ==========================================
BASE_DIR = Path(__file__).resolve().parent
GHIDRA_DIR = BASE_DIR / "ghidra_12.2_PUBLIC_20261016"
HEADLESS_BAT = GHIDRA_DIR / "support" / "pyghidraRun.bat"
POST_SCRIPT = BASE_DIR / "export_decompiled.py"
REPORTS_DIR = BASE_DIR / "reports"

OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL_NAME = "gemma4:12b"

def calculate_sha256(file_path: Path) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def run_ghidra_headless(binary_path: Path) -> str:
    """Ghidra analyzeHeadless をバックグラウンド実行してC言語風の逆コンパイルコードを取得する"""
    if not HEADLESS_BAT.exists():
        raise FileNotFoundError(f"analyzeHeadless.bat が見つかりません: {HEADLESS_BAT}")
    if not POST_SCRIPT.exists():
        raise FileNotFoundError(f"逆コンパイル用スクリプトが見つかりません: {POST_SCRIPT}")

    temp_dir = Path(tempfile.mkdtemp(prefix="ghidra_proj_"))
    out_txt = temp_dir / "decompiled_output.txt"

    try:
        cmd = [
            str(HEADLESS_BAT),
            "--headless",
            str(temp_dir),
            "AutoTriageProj",
            "-import", str(binary_path),
            "-scriptPath", str(BASE_DIR),
            "-postScript", POST_SCRIPT.name, str(out_txt),
            "-deleteProject"
        ]

        print("[*] Ghidra ヘッドレス解析・逆コンパイルを実行中（数十秒〜数分かかります）...")
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=600  # 最大10分タイムアウト
        )

        if not out_txt.exists():
            full_log = (proc.stdout or "") + "\n" + (proc.stderr or "")
            # ERROR または Exception を含む行を優先抽出
            err_lines = [l for l in full_log.splitlines() if "ERROR" in l or "Exception" in l]
            err_summary = "\n".join(err_lines[:15]) if err_lines else full_log[-1500:]
            raise RuntimeError(f"Ghidra からの逆コンパイル出力が生成されませんでした。\n[エラー抜粋]\n{err_summary}")

        return out_txt.read_text(encoding="utf-8", errors="ignore")

    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)

def ask_gemma_decompiled(file_name: str, file_hash: str, decompiled_code: str) -> str:
    """Gemma 4 に逆コンパイルされたCコードを解析させる"""
    prompt = f"""
あなたは経験豊富なマルウェアリバースエンジニアです。Ghidra によってバイナリから自動逆コンパイルされたC言語風の疑似コードを分析し、このプログラムの具体的な悪性機能・処理フローを日本語で分かりやすく解説してください。

【重要ルール】
- 冗長な前置きや挨拶は省き、すぐ本題から書き始めてください。
- 関数名（FUN_xxxx や main 等）や呼び出されているWindows APIを根拠として明示しながら解説してください。
- パッキング（UPX等による圧縮・難読化）が疑われ、意味のある処理が読み取れない場合はその旨を正直に記載してください。

【出力フォーマット】
### 1. バイナリコード解析の結論
- **判定:** （悪性バイナリ / 不審・要詳細解析 / 正規ツールの可能性）
- **プログラムの正体・目的:** （ローダー、インジェクター、情報窃取型、バックドアなど3行以内で要約）

### 2. 主要関数ごとの処理ロジック解説
（抽出された関数 `main` や `FUN_xxxx` ごとに、どのAPIを使って何をしているかを箇条書きで解説）

### 3. 検知された危険な挙動・回避技術
（プロセスインジェクション、APIの動的解決、アンチデバッグ、暗号化通信、永続化などの有無）

### 4. コード内から読み取れる指標（IoC・痕跡）
（コード内にハードコードされたURL、IP、ファイルパス、レジストリキー、ミューテックス名などがあれば列挙）

=== 検体情報 ===
ファイル名: {file_name}
SHA256: {file_hash}

=== Ghidra 逆コンパイルコード（重要関数抜粋） ===
{decompiled_code[:5500]}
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
    # 接続30秒、トークン間隔600秒（10分）のタイムアウト設定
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
        print("使い方: python analyze_ghidra.py <検体バイナリ(.exe/.dll等)>")
        sys.exit(1)

    target = Path(sys.argv[1].strip().strip('"'))
    if not target.exists():
        print(f"[ERROR] ファイルが見つかりません: {target}")
        sys.exit(1)

    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    file_hash = calculate_sha256(target)

    print("=================================================================")
    print(f"[*] Ghidra 自動逆コンパイル＆AIコード解析 ({MODEL_NAME})")
    print(f"[*] 対象ファイル : {target.name}")
    print(f"[*] SHA256       : {file_hash}")
    print("=================================================================")

    try:
        decompiled_text = run_ghidra_headless(target)

        # 生の逆コンパイルコードも確認用に保存
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_stem = target.stem[:30]
        raw_code_file = REPORTS_DIR / f"ghidra_code_{safe_stem}_{timestamp}.c.txt"
        raw_code_file.write_text(decompiled_text, encoding="utf-8")
        print(f"[*] 逆コンパイル生コード保存: {raw_code_file.name}")

        print(f"[*] ローカルAI ({MODEL_NAME}) でソースコードを解析中...")
        report_md = ask_gemma_decompiled(target.name, file_hash, decompiled_text)

        report_file = REPORTS_DIR / f"ghidra_report_{safe_stem}_{timestamp}.md"
        full_report = (
            f"# Ghidra 逆コンパイル・コード解析レポート\n\n"
            f"- **解析日時:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
            f"- **対象ファイル:** `{target.name}`\n"
            f"- **SHA256:** `{file_hash}`\n"
            f"- **逆コンパイル生データ:** `{raw_code_file.name}`\n\n---\n\n"
            f"{report_md}\n"
        )
        total_cs_len = len(full_cs_dump)
        sent_cs_len = min(len(ai_target_code), 5500)
        cs_cov = (sent_cs_len / total_cs_len * 100) if total_cs_len > 0 else 100.0
        cov_line = f"- **C# 全体コード解析カバー率:** **{cs_cov:.1f}%** （AI送信: `{sent_cs_len:,}` 文字 / 全体生コード: `{total_cs_len:,}` 文字）\n"
        report_file.write_text(full_report, encoding="utf-8")

        print("\n" + full_report)
        print("=================================================================")
        print(f"[*] レポート保存完了: {report_file}")

    except Exception as e:
        print(f"[ERROR] {e}")

if __name__ == "__main__":
    main()
