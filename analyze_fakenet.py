import os
import re
import sys
import json
import requests
from pathlib import Path
from datetime import datetime

# ==========================================
# 設定定数
# ==========================================
BASE_DIR = Path(__file__).resolve().parent
SANDBOX_OUT_DIR = BASE_DIR / "sandbox_out"
REPORTS_DIR = BASE_DIR / "reports"
OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL_NAME = "gemma4:12b"

# Windows Sandbox起動時に発生するOS標準ノイズ通信（解析対象外にするもの）
OS_NOISE_DOMAINS = (
    "microsoft.com", "windowsupdate.com", "msftconnecttest.com",
    "digicert.com", "verisign.com", "lencr.org", "bing.com",
    "msn.com", "live.com", "akadns.net", "trafficmanager.net"
)

def collect_fakenet_logs(log_dir: Path) -> tuple[str, list[str], list[str]]:
    """sandbox_out 内のテキストログから通信記録と不審な宛先・リクエストを抽出する"""
    if not log_dir.exists():
        raise FileNotFoundError(f"ログフォルダが見つかりません: {log_dir}")

    log_files = sorted(
        [p for p in log_dir.rglob("*") if p.is_file() and p.suffix.lower() in (".txt", ".log", ".csv")],
        key=lambda p: p.stat().st_mtime,
        reverse=True
    )

    if not log_files:
        raise FileNotFoundError(f"{log_dir} 内に解析可能なログファイル(.txt/.log)がありません。")

    extracted_lines = []
    suspicious_domains = set()
    suspicious_urls = set()

    # FakeNet-NG の特徴的なイベント行を抽出するキーワード
    target_keywords = (
        "HTTP", "HTTPS", "DNS", "POST ", "GET ", "Host:", "User-Agent:",
        "TCP", "UDP", "SMTP", "FTP", "IRC", "Received", "Request", "Listener"
    )

    for lf in log_files[:5]:  # 最新5ファイルまで対象
        try:
            content = lf.read_text(encoding="utf-8", errors="ignore")
        except Exception:
            continue

        extracted_lines.append(f"--- ファイル: {lf.name} ---")
        for line in content.splitlines():
            line_s = line.strip()
            if not line_s:
                continue

            # OS標準のノイズドメインを含む行はスキップ
            if any(noise in line_s.lower() for noise in OS_NOISE_DOMAINS):
                continue

            if any(kw in line_s for kw in target_keywords):
                extracted_lines.append(line_s[:300])

            # URL / ドメイン抽出
            for u in re.findall(r'https?://[^\s\'"<>]+', line_s):
                if not any(noise in u.lower() for noise in OS_NOISE_DOMAINS):
                    suspicious_urls.add(u)
            for m in re.findall(r'(?:Host:|DNS.*?Query.*?for|domain[:\s]+)\s*([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})', line_s, re.IGNORECASE):
                if not any(noise in m.lower() for noise in OS_NOISE_DOMAINS):
                    suspicious_domains.add(m)

    summary_text = "\n".join(extracted_lines)
    return summary_text[:3500], sorted(suspicious_domains), sorted(suspicious_urls)

def ask_gemma_fakenet(log_summary: str, domains: list[str], urls: list[str]) -> str:
    """Gemma 4 に FakeNet-NG の動的通信ログを解析させる"""
    ioc_block = (
        f"抽出ドメイン: {', '.join(domains) if domains else 'なし'}\n"
        f"抽出URL: {', '.join(urls) if urls else 'なし'}"
    )

    prompt = f"""
あなたは経験豊富なマルウェア動的解析アナリストです。Windows Sandbox 上の FakeNet-NG で取得した通信ログを分析し、検体が外部とどのような通信（C2通信、ペイロードダウンロード、情報送信など）を試みたかを日本語で分かりやすくレポートしてください。

【重要ルール】
- 冗長な前置きや挨拶は省き、すぐ本題から書き始めてください。
- 事実（ログに記録されたプロトコル、メソッド、宛先、User-Agent、送信データ）と推測を明確に分けてください。
- 通信が全く観測されていない場合は「外部への不審な通信は未観測（またはサンドボックス検知により活動を停止した可能性）」と客観的に記載してください。

【出力フォーマット】
### 1. 動的通信解析の結論
- **通信活動の有無:** （不審な外部通信を検知 / 通信未観測 / 要追加調査）
- **推定される通信の目的:** （C2ビーコン、追加マルウェアのダウンロード、窃取データの外部送信など3行以内で要約）

### 2. 観測されたネットワーク挙動の詳細
（DNS名前解決、HTTP/HTTPSリクエストのGET/POST内容、User-Agentの特徴、不審なポート通信などを箇条書きで解説）

### 3. 動的解析で判明したネットワークIoC一覧
（ログから抽出されたC2候補ドメイン、URL、IPアドレスを列挙）

### 4. 推奨されるネットワーク防御アクション
（ファイアウォール・プロキシでのブロック対象や、プロキシログでの過去アクセス調査手順を提示）

=== 事前抽出されたネットワーク指標 ===
{ioc_block}

=== FakeNet-NG ログ抜粋 ===
{log_summary}
"""

    payload = {
        "model": MODEL_NAME,
        "prompt": prompt,
        "stream": True,
        "options": {
            "num_ctx": 6144,      # 8192 から 6144 に軽量化（高速化）
            "num_predict": 1800,  # 2500 から 1800 に調整（完結保証）
            "temperature": 0.1
        }
    }

    print("\n--- AI 解析出力（リアルタイム生成） ---")
    full_response = []
    # 接続タイムアウト30秒、応答間隔タイムアウト600秒（10分）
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
    print("\n---------------------------------------\n")
    return "".join(full_response).strip()

def main():
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    target_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else SANDBOX_OUT_DIR

    print("=================================================================")
    print("[*] FakeNet-NG 動的通信ログ自動解析 (gemma4:12b)")
    print(f"[*] 対象フォルダ: {target_dir}")
    print("=================================================================")

    try:
        log_summary, domains, urls = collect_fakenet_logs(target_dir)
        print(f"[*] ログ抽出完了 (ドメイン: {len(domains)}件 / URL: {len(urls)}件)")
        print(f"[*] ローカルAI ({MODEL_NAME}) で通信挙動を解析中...")

        report_md = ask_gemma_fakenet(log_summary, domains, urls)

        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        out_file = REPORTS_DIR / f"fakenet_report_{timestamp}.md"
        full_report = (
            f"# FakeNet-NG 動的通信解析レポート\n\n"
            f"- **解析日時:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
            f"- **ログ参照元:** `{target_dir}`\n\n---\n\n"
            f"{report_md}\n"
        )
        out_file.write_text(full_report, encoding="utf-8")

        print("\n" + full_report)
        print("=================================================================")
        print(f"[*] レポート保存完了: {out_file}")
    except Exception as e:
        print(f"[ERROR] {e}")

if __name__ == "__main__":
    main()
