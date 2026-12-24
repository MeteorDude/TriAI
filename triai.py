import sys

LANG_MODE = "ja"
_clean_argv = [sys.argv[0]]
_i = 1
while _i < len(sys.argv):
    if sys.argv[_i] in ("--lang", "-l") and _i + 1 < len(sys.argv):
        LANG_MODE = sys.argv[_i + 1].lower()
        _i += 2
    elif sys.argv[_i].startswith("--lang="):
        LANG_MODE = sys.argv[_i].split("=", 1)[1].lower()
        _i += 1
    else:
        _clean_argv.append(sys.argv[_i])
        _i += 1
sys.argv = _clean_argv
if LANG_MODE not in ("en", "ja"):
    LANG_MODE = "ja"

def tr(ja_text: str, en_text: str) -> str:
    return en_text if LANG_MODE == "en" else ja_text

import os
import re
import math
import json
import struct
import gzip
import email
import shutil
import base64
import hashlib
import zipfile
import tempfile
import subprocess
import xml.etree.ElementTree as ET
from email import policy
from datetime import datetime
from pathlib import Path
import requests
import ollama

# ==========================================
# 基本設定
# ==========================================
MODEL_NAME = "gemma4:12b"
#MODEL_NAME = "gemma4:e4b"
GTI_API_KEY = os.environ.get("GTI_API_KEY", "").strip()
BASE_URL = "https://virustotal.com" + "/api/v3"

CAPA_CMD = "capa"
FLOSS_CMD = "floss"
BOXJS_CMD = "box-js"
SEVENZIP_CMD = shutil.which("7z") or r"C:\Program Files\7-Zip\7z.exe"

BASE_DIR = Path(__file__).resolve().parent
DROPS_DIR = BASE_DIR / "extracted_drops"
REPORTS_DIR = BASE_DIR / "reports"

DOTNET_SCRIPT = BASE_DIR / "analyze_dotnet.py"
GHIDRA_SCRIPT = BASE_DIR / "analyze_ghidra.py"

# ==========================================
# ユーティリティ・カテゴリ自動判別
# ==========================================
def calculate_sha256(file_path: Path) -> str:
    sha256 = hashlib.sha256()
    with open(file_path, 'rb') as f:
        for chunk in iter(lambda: f.read(8192), b''):
            sha256.update(chunk)
    return sha256.hexdigest()

def calculate_entropy(data: str) -> float:
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    for char in set(data):
        p_x = data.count(char) / length
        entropy -= p_x * math.log2(p_x)
    return entropy

def compress_large_script(content: str, max_len: int = 8000) -> str:
    if len(content) <= max_len:
        return content
    half = max_len // 2
    return content[:half] + "\n\n... [中略: 大容量スクリプトのため省略] ...\n\n" + content[-half:]

def check_file_category(file_path: Path) -> tuple[str, str]:
    """マジックナンバーと拡張子・内部構造からファイル種別を判定する"""
    try:
        with open(file_path, 'rb') as f:
            header = f.read(4096)
    except Exception as e:
        return "unsupported", f"ファイルの読み込みに失敗しました: {e}"

    if not header:
        return "unsupported", "ファイルが空（0バイト）です。"

    # 1. 実行ファイル・バイナリ (Windows PE / Linux ELF)
    if header.startswith(b'MZ'):
        return "binary", tr("Windows 実行ファイル / DLL (PEバイナリ)", "Windows Executable / DLL (PE Binary)")
    if header.startswith(b'\x7fELF'):
        return "binary", tr("Linux 実行ファイル / 共有ライブラリ (ELFバイナリ)", "Linux Executable / Shared Library (ELF Binary)")

    # 2. ZIP / Android APK / 新形式Office (OOXML)
    if header.startswith(b'PK\x03\x04'):
        if zipfile.is_zipfile(file_path):
            try:
                with zipfile.ZipFile(file_path, 'r') as zf:
                    names = zf.namelist()
                    if 'AndroidManifest.xml' in names and any(n.endswith('.dex') for n in names):
                        return "apk", tr("Android アプリケーションパッケージ (APK)", "Android Application Package (APK)")
                    if any(n.startswith('word/') for n in names):
                        return "office", tr("新形式 Office 文書 (OOXML: DOCX)", "Modern Office Document (OOXML: DOCX)")
                    if any(n.startswith('xl/') for n in names):
                        return "office", tr("新形式 Office 文書 (OOXML: XLSX)", "Modern Office Document (OOXML: XLSX)")
                    if any(n.startswith('ppt/') for n in names):
                        return "office", tr("新形式 Office 文書 (OOXML: PPTX)", "Modern Office Document (OOXML: PPTX)")
                    if '[Content_Types].xml' in names:
                        return "office", tr("新形式 Office 文書 (OOXML)", "Modern Office Document (OOXML)")
            except Exception:
                pass
        return "archive", tr("ZIP 圧縮アーカイブ", "ZIP Compressed Archive")

    # ★ここを追加：2.5 旧形式 Office / 複合バイナリ文書 (OLE2: DOC / XLS / PPT / 拡張子偽装DOCX)
    if header.startswith(b'\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1'):
        return "office", tr("旧形式 Office 文書 / 複合バイナリ (OLE2)", "Legacy Office Document / Compound Binary (OLE2)")

    # 3. メールファイル (.eml) 判定
    ext = file_path.suffix.lower()
    if ext == '.eml' or re.match(rb'^(Return-Path:|Received:|From:|To:|Subject:|MIME-Version:|Date:)', header, re.IGNORECASE):
        return "eml", tr("電子メールファイル (.eml)", "Email Message File (.eml)")

    # 3.5 PDF ドキュメント
    if header.startswith(b'%PDF'):
        return "pdf", tr("PDF ドキュメント", "PDF Document")

    # 3.6 Microsoft Cabinet アーカイブ (.cab / 拡張子偽装対応)
    if header.startswith(b'MSCF'):
        return "cab", tr("Microsoft Cabinet アーカイブ (CAB)", "Microsoft Cabinet Archive (CAB)")

    # 4. 7-Zip 対応アーカイブ (RAR4/RAR5, 7z, GZIP, XZ/TXZ, TAR, ISO)
    sevenzip_sigs = [
        (b'Rar!\x1a\x07', "RAR アーカイブ"),
        (b'7z\xbc\xaf\x27\x1c', "7-Zip アーカイブ"),
        (b'\x1f\x8b\x08', "GZIP 圧縮アーカイブ"),
        (b'\xfd7zXZ\x00', "XZ / TXZ 圧縮アーカイブ"),
    ]
    for sig, desc in sevenzip_sigs:
        if header.startswith(sig):
            return "7z_archive", desc
    if file_path.suffix.lower() in ('.iso', '.img', '.rar', '.7z', '.tar', '.gz', '.xz', '.txz', '.tgz'):
        return "7z_archive", f"ディスクイメージ / 圧縮アーカイブ ({file_path.suffix.lower()})"

    # 5. 不明バイナリ (XOR暗号化コンテナ等の可能性あり)
    if b'\x00' in header and not (header.startswith(b'\xff\xfe') or header.startswith(b'\xfe\xff')):
        return "unsupported", tr("不明なバイナリデータ（非テキスト・非PE/ELF）", "Unknown Binary Data (Non-text / Non-PE/ELF)")

    return "script", tr("テキスト / スクリプト形式", "Text / Script Format")

# ==========================================
# フェーズ3：GTI API 連携モジュール
# ==========================================
def query_gti_file(file_hash: str) -> tuple[str, bool, list[tuple[str, str]]]:
    if not GTI_API_KEY:
        return tr("GTI_API_KEY 未設定のため外部API照会をスキップしました（ローカル解析モードで実行）", "GTI_API_KEY not set; skipped external API lookup (running in local mode)."), False, []
    headers = {"x-apikey": GTI_API_KEY}

    try:
        resp = requests.get(f"{BASE_URL}/files/{file_hash}", headers=headers, timeout=25)
        if resp.status_code == 404:
            return tr("GTI データベース未登録（完全な新種・未公開検体の可能性が高い）", "Unregistered in GTI Database (Likely a brand-new or private sample)."), False, []
        if resp.status_code != 200:
            return f"GTI 照会エラー (HTTP {resp.status_code})", False, []

        attrs = resp.json().get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total = sum(stats.values()) if stats else 0

        threat_class = attrs.get("popular_threat_classification", {})
        suggested_label = threat_class.get("suggested_threat_label", "不明")
        gti_assess = attrs.get("gti_assessment", {})
        gti_verdict = gti_assess.get("verdict", {}).get("value", "情報なし")
        gti_severity = gti_assess.get("severity", {}).get("value", "情報なし")

        SANDBOX_NOISE_DOMAINS = (
            "adobe.net", "adobe.com", "microsoft.com", "windowsupdate.com",
            "digicert.com", "verisign.com", "lencr.org", "cloudfront.net",
            "ethos508-prod-va6", "amazonaws.com"
        )
        SANDBOX_NOISE_TAGS = {
            "calls-wmi", "autoaction", "checks-user-input", "long-sleeps",
            "runtime-modules", "detect-debug-environment"
        }

        raw_tags = attrs.get("tags", [])
        if malicious == 0:
            filtered_tags = [t for t in raw_tags if t.lower() not in SANDBOX_NOISE_TAGS]
        else:
            filtered_tags = raw_tags
        tags = ", ".join(filtered_tags[:12])
        names = ", ".join(attrs.get("names", [])[:5])

        actors, families = [], []
        for endpoint, target_list in [("threat_actors", actors), ("malware_families", families)]:
            try:
                r_assoc = requests.get(f"{BASE_URL}/files/{file_hash}/{endpoint}", headers=headers, timeout=15)
                if r_assoc.status_code == 200:
                    for item in r_assoc.json().get("data", []):
                        name = item.get("attributes", {}).get("name") or item.get("id")
                        if name:
                            target_list.append(name)
            except Exception:
                pass

        contacted_c2 = []
        extra_iocs = []
        for rel_type, label in [("contacted_urls", "URL"), ("contacted_domains", "Domain"), ("contacted_ips", "IP")]:
            try:
                r_rel = requests.get(f"{BASE_URL}/files/{file_hash}/{rel_type}?limit=10", headers=headers, timeout=15)
                if r_rel.status_code == 200:
                    for item in r_rel.json().get("data", []):
                        item_attrs = item.get("attributes", {})
                        val = item_attrs.get("url") or item.get("id")
                        if val:
                            if malicious == 0 and any(noise in val.lower() for noise in SANDBOX_NOISE_DOMAINS):
                                continue
                            contacted_c2.append(f"[{label}] {val}")
                            if label == "Domain":
                                extra_iocs.append(("domain", val))
                            elif label == "IP":
                                extra_iocs.append(("ip", val))
            except Exception:
                pass

        dropped_gti_files = []
        for rel_type in ["dropped_files", "bundled_files"]:
            try:
                r_drop = requests.get(f"{BASE_URL}/files/{file_hash}/{rel_type}?limit=10", headers=headers, timeout=15)
                if r_drop.status_code == 200:
                    for item in r_drop.json().get("data", []):
                        d_sha256 = item.get("id")
                        d_attrs = item.get("attributes", {})
                        d_names = d_attrs.get("names", [])
                        d_name = d_names[0] if d_names else "名称不明"
                        d_mal = d_attrs.get("last_analysis_stats", {}).get("malicious", 0)
                        if d_mal > 0:
                            dropped_gti_files.append(f"{d_name} (悪性:{d_mal}, SHA256:{d_sha256})")
            except Exception:
                pass

        is_malicious = (malicious > 0) or (len(actors) > 0) or (len(families) > 0)

        if LANG_MODE == "en":
            _v = "N/A" if gti_verdict == "情報なし" else gti_verdict
            _s = "N/A" if gti_severity == "情報なし" else gti_severity
            _l = "Unknown" if suggested_label == "不明" else suggested_label
            summary_lines = [
                f"- Detection Engines: {malicious} (Malicious) / {suspicious} (Suspicious) / Total {total} engines",
                f"- GTI Verdict: {_v} / Severity: {_s} / Suggested Label: {_l}",
                f"- Associated Families (GTI): {', '.join(families) if families else 'None identified'}",
                f"- Associated Threat Actors (GTI): {', '.join(actors) if actors else 'None identified'}",
                f"- GTI Observed Network C2: {', '.join(contacted_c2[:6]) if contacted_c2 else 'No network records on GTI'}",
                f"- Observed Filenames: {names if names else 'None'}",
                f"- Tags: {tags if tags else 'None'}",
                f"- GTI Observed Dropped Files (Malicious only): {', '.join(dropped_gti_files[:5]) if dropped_gti_files else 'No malicious drops recorded'}"
            ]
        else:
            summary_lines = [
                f"- 検知エンジン数: {malicious} (悪性) / {suspicious} (不審) / 全 {total} エンジン",
                f"- GTI 総合判定: {gti_verdict} / 深刻度: {gti_severity} / 推定ラベル: {suggested_label}",
                f"- 関連ファミリー (GTI): {', '.join(families) if families else '特定なし'}",
                f"- 関連脅威アクター (GTI): {', '.join(actors) if actors else '特定なし'}",
                f"- GTI観測済み通信先 (C2候補): {', '.join(contacted_c2[:6]) if contacted_c2 else 'GTI上の通信記録なし'}",
                f"- 過去の観測ファイル名例: {names if names else 'なし'}",
                f"- 特徴タグ: {tags if tags else 'なし'}",
                f"- GTI観測済みドロップファイル(悪性検知のみ): {', '.join(dropped_gti_files[:5]) if dropped_gti_files else '悪性ドロップ記録なし'}"
            ]
        return "\n".join(summary_lines), is_malicious, extra_iocs

    except Exception as e:
        return f"GTI 照会中に通信例外が発生しました: {e}", False, []

def query_gti_ioc(ioc_value: str, ioc_type: str) -> str:
    """抽出されたドメインやIPアドレスの検知数・カテゴリ・関連コレクション(Associations)をGTIから取得する"""
    if not GTI_API_KEY:
        return ""
    headers = {"x-apikey": GTI_API_KEY, "accept": "application/json"}
    endpoint = "domains" if ioc_type == "domain" else "ip_addresses"
    try:
        resp = requests.get(f"{BASE_URL}/{endpoint}/{ioc_value}", headers=headers, timeout=15)
        if resp.status_code != 200:
            return ""

        attrs = resp.json().get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        mal = stats.get("malicious", 0)
        sus = stats.get("suspicious", 0)
        country = attrs.get("country", "")

        categories = attrs.get("categories", {})
        cat_values = list(set(categories.values())) if isinstance(categories, dict) else []
        cat_str = ", ".join(cat_values[:5])

        gti_score = attrs.get("gti_assessment", {}).get("threat_score", {}).get("value", "")

        assoc_names = []
        try:
            r_col = requests.get(f"{BASE_URL}/{endpoint}/{ioc_value}/collections?limit=5", headers=headers, timeout=10)
            if r_col.status_code == 200:
                for item in r_col.json().get("data", []):
                    c_name = item.get("attributes", {}).get("name") or item.get("id")
                    if c_name:
                        assoc_names.append(c_name)
        except Exception:
            pass

        details = [f"悪性判定: {mal} / 不審判定: {sus}"]
        if gti_score != "":
            details.append(f"GTIスコア: {gti_score}/100")
        if country:
            details.append(f"国: {country}")
        if cat_str:
            details.append(f"カテゴリ: {cat_str}")
        if assoc_names:
            details.append(f"関連コレクション/観測履歴(Associations): {', '.join(assoc_names[:3])}")

        return f"  * {ioc_value} -> {' / '.join(details)}"
    except Exception:
        return ""

# ==========================================
# フェーズ5：メール (.eml) & ZIP / CAB / XOR 自動展開モジュール
# ==========================================
def extract_zip_archive(file_path: Path) -> tuple[str, list[Path]]:
    """ZIPを展開し、サマリーと抽出された実体ファイル(Pathリスト)を返す"""
    safe_stem = re.sub(r'[\\/:*?"<>|]', '_', file_path.stem)[:40]
    save_dir = DROPS_DIR / f"zip_{safe_stem}"
    save_dir.mkdir(parents=True, exist_ok=True)

    extracted_paths = []
    info_lines = []
    common_passwords = [None, b"infected", b"virus", b"malware", b"1234", b"123456", b"password"]

    try:
        with zipfile.ZipFile(file_path, 'r') as zf:
            members = [m for m in zf.infolist() if not m.is_dir()]
            info_lines.append(f"【ZIP 内包ファイル一覧】全 {len(members)} 件")

            for member in members[:10]:
                clean_name = Path(member.filename).name
                if not clean_name:
                    continue

                extracted_ok = False
                for pwd in common_passwords:
                    try:
                        data = zf.read(member.filename, pwd=pwd)
                        dest = save_dir / clean_name
                        dest.write_bytes(data)
                        extracted_paths.append(dest)
                        pwd_note = f" (パスワード '{pwd.decode()}' で自動解除)" if pwd else ""
                        info_lines.append(f"  - 展開成功: {clean_name} ({len(data):,} bytes){pwd_note} / 保存先: {dest}")
                        extracted_ok = True
                        break
                    except RuntimeError:
                        continue
                    except Exception:
                        break

                if not extracted_ok:
                    info_lines.append(f"  - [暗号化ロック] {clean_name} : パスワード保護されており自動展開できません（PPAP型フィッシングの可能性）。")

    except Exception as e:
        info_lines.append(f"【ZIP 展開エラー】{e}")

    return "\n".join(info_lines), extracted_paths

def extract_cab_archive(file_path: Path) -> tuple[str, list[Path]]:
    """Windows標準の expand コマンドで CAB アーカイブを展開し、抽出されたファイル一覧を返す"""
    safe_stem = re.sub(r'[\\/:*?"<>|]', '_', file_path.stem)[:40]
    save_dir = DROPS_DIR / f"cab_{safe_stem}"
    save_dir.mkdir(parents=True, exist_ok=True)

    extracted_paths = []
    info_lines = []

    try:
        cmd = ["expand", str(file_path), "-F:*", str(save_dir)]
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="cp932", errors="replace", timeout=60)

        members = [p for p in save_dir.rglob("*") if p.is_file()]
        info_lines.append(f"【CAB 内包ファイル一覧】全 {len(members)} 件 (元ファイル拡張子: {file_path.suffix})")
        if file_path.suffix.lower() != ".cab":
            info_lines.append(f"【重要警告：拡張子偽装】拡張子は '{file_path.suffix}' ですが、実体は Microsoft Cabinet (MSCF) 圧縮アーカイブです。")

        for m in members[:15]:
            extracted_paths.append(m)
            info_lines.append(f"  - 展開成功: {m.name} ({m.stat().st_size:,} bytes) / 保存先: {m}")

        if not members:
            err = (proc.stderr or proc.stdout).strip()
            info_lines.append(f"【CAB 展開警告】ファイルが抽出されませんでした。\n詳細: {err[:300]}")

    except Exception as e:
        info_lines.append(f"【CAB 展開エラー】{e}")

    return "\n".join(info_lines), extracted_paths

def extract_7z_archive(file_path: Path) -> tuple[str, list[Path]]:
    """7-Zip (7z.exe) を使用して RAR / 7z / GZIP / XZ(.txz) / ISO 等を自動展開する"""
    if not Path(SEVENZIP_CMD).exists() and not shutil.which(SEVENZIP_CMD):
        return f"【アーカイブ展開エラー】7-Zip が見つかりません: {SEVENZIP_CMD}", []

    safe_stem = re.sub(r'[\\/:*?"<>|]', '_', file_path.stem)[:40]
    save_dir = DROPS_DIR / f"7z_{safe_stem}"
    save_dir.mkdir(parents=True, exist_ok=True)

    extracted_paths = []
    info_lines = []
    common_passwords = ["", "infected", "virus", "malware", "1234", "123456", "password"]

    try:
        extracted_ok = False
        used_pwd = ""
        last_err = ""

        for pwd in common_passwords:
            for old in save_dir.rglob("*"):
                if old.is_file():
                    old.unlink(missing_ok=True)

            cmd = [SEVENZIP_CMD, "x", "-y", f"-p{pwd}", f"-o{save_dir}", str(file_path)]
            proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=90)
            members = [p for p in save_dir.rglob("*") if p.is_file()]

            if proc.returncode == 0 and members:
                extracted_ok = True
                used_pwd = pwd
                break
            last_err = (proc.stderr or proc.stdout).strip()

        if extracted_ok:
            members = sorted([p for p in save_dir.rglob("*") if p.is_file()])
            # .txz や .tgz 展開後に .tar が1つだけ出てきた場合、続けて TAR も自動展開する
            if len(members) == 1 and members[0].suffix.lower() == ".tar":
                tar_file = members[0]
                tar_out = save_dir / "tar_extracted"
                tar_out.mkdir(parents=True, exist_ok=True)
                subprocess.run([SEVENZIP_CMD, "x", "-y", f"-o{tar_out}", str(tar_file)], capture_output=True, text=True, timeout=60)
                tar_members = sorted([p for p in tar_out.rglob("*") if p.is_file()])
                if tar_members:
                    members = tar_members

            pwd_note = f" (パスワード '{used_pwd}' で自動解除)" if used_pwd else ""
            info_lines.append(f"【7-Zip アーカイブ展開成功】全 {len(members)} 件{pwd_note}")
            for m in members[:15]:
                extracted_paths.append(m)
                info_lines.append(f"  - 展開成功: {m.name} ({m.stat().st_size:,} bytes) / 保存先: {m}")
        else:
            if "Wrong password" in last_err or "Data Error in encrypted file" in last_err:
                info_lines.append("【重要警告：暗号化ロック検知】パスワード保護されたアーカイブのため自動展開できません（PPAP型フィッシング・解析回避手口）。")
            else:
                info_lines.append(f"【7-Zip 展開警告】ファイルを抽出できませんでした。\n詳細: {last_err[:300]}")

    except Exception as e:
        info_lines.append(f"【7-Zip 展開エラー】{e}")

    return "\n".join(info_lines), extracted_paths

def try_auto_xor_decrypt(file_path: Path) -> tuple[str, Path | None]:
    """不明バイナリに対して 1バイト XOR (0x01..0xFF) を総当たりし、既知のマジックナンバー(MZ/MSCF/PK)が現れたら自動復号する"""
    try:
        data = file_path.read_bytes()
        if len(data) < 64:
            return "", None

        head = data[:16]
        known_sigs = [
            (b"MSCF", ".cab", tr("Microsoft Cabinet アーカイブ (CAB)", "Microsoft Cabinet Archive (CAB)")),
            (b"MZ", ".exe", "Windows 実行ファイル / DLL (PE)"),
            (b"PK\x03\x04", ".zip", "ZIP アーカイブ"),
        ]

        for key in range(1, 256):
            dec_head = bytes(b ^ key for b in head)
            for sig, ext, label in known_sigs:
                if dec_head.startswith(sig):
                    safe_stem = re.sub(r'[\\/:*?"<>|]', '_', file_path.stem)[:40]
                    save_dir = DROPS_DIR / f"xor_{safe_stem}"
                    save_dir.mkdir(parents=True, exist_ok=True)
                    out_path = save_dir / f"{file_path.stem}_xor0x{key:02X}{ext}"
                    out_path.write_bytes(bytes(b ^ key for b in data))

                    msg = (
                        f"【自動XOR復号成功】1バイト XOR 鍵 `0x{key:02X}` による暗号化を検知・解除しました。\n"
                        f"  - 復号後の正体: {label}\n"
                        f"  - 保存先パス  : {out_path} ({out_path.stat().st_size:,} bytes)"
                    )
                    return msg, out_path
    except Exception:
        pass
    return "", None

def parse_eml_file(file_path: Path) -> tuple[str, list[tuple[str, str]], list[Path]]:
    """メール(.eml)からヘッダ・本文URL・添付ファイルを抽出する"""
    safe_stem = re.sub(r'[\\/:*?"<>|]', '_', file_path.stem)[:40]
    save_dir = DROPS_DIR / f"eml_{safe_stem}"

    sections = []
    found_iocs = []
    attachment_paths = []

    try:
        raw_bytes = file_path.read_bytes()
        msg = email.message_from_bytes(raw_bytes, policy=policy.default)

        headers_info = [
            f"- From (送信元): {msg.get('From', '不明')}",
            f"- Reply-To (返信先): {msg.get('Reply-To', 'なし')}",
            f"- Return-Path: {msg.get('Return-Path', 'なし')}",
            f"- Subject (件名): {msg.get('Subject', 'なし')}",
            f"- Date (日時): {msg.get('Date', '不明')}",
            f"- Authentication-Results: {str(msg.get('Authentication-Results', 'なし'))[:200]}"
        ]
        sections.append("【メールヘッダ情報】\n" + "\n".join(headers_info))

        body_texts = []
        for part in msg.walk():
            ctype = part.get_content_type()
            disp = str(part.get("Content-Disposition", ""))
            if "attachment" not in disp and ctype in ["text/plain", "text/html"]:
                try:
                    payload_text = part.get_content()
                    if isinstance(payload_text, str):
                        clean_txt = re.sub(r'<[^>]+>', ' ', payload_text)
                        clean_txt = re.sub(r'\s+', ' ', clean_txt).strip()
                        body_texts.append(clean_txt)
                        for url_m in re.findall(r'https?://[^\s\'"<>]+', payload_text):
                            for dom in re.findall(r'https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})', url_m):
                                found_iocs.append(("domain", dom))
                except Exception:
                    pass

        if body_texts:
            combined_body = "\n".join(body_texts)
            urls_in_body = list(set(re.findall(r'https?://[^\s\'"<>]+', combined_body)))
            if urls_in_body:
                sections.append("【メール本文内の抽出URL】\n" + "\n".join(f"  - {u}" for u in urls_in_body[:15]))
            sections.append(f"【メール本文抜粋】\n{combined_body[:1000]}")

        # 3. 添付ファイルの抽出・保存（通常の添付ファイル ＋ ファイル名偽装/欠落MIMEパート）
        part_idx = 0
        for part in msg.walk():
            if part.is_multipart():
                continue
            ctype = part.get_content_type()
            filename = part.get_filename()
            # 本文テキスト以外のパート（application/* や octet-stream、またはファイル名付きパート）をすべて検査
            if filename or ctype not in ("text/plain", "text/html"):
                att_bytes = part.get_payload(decode=True)
                if att_bytes and len(att_bytes) >= 128:
                    save_dir.mkdir(parents=True, exist_ok=True)
                    part_idx += 1
                    if filename:
                        clean_fname = Path(filename).name
                    else:
                        # ファイル名が削られている場合、マジックナンバーから拡張子を自動推定
                        ext_guess = ".bin"
                        if att_bytes.startswith(b"PK\x03\x04"):
                            ext_guess = ".zip_or_office"
                        elif att_bytes.startswith(b"\xd0\xcf\x11\xe0"):
                            ext_guess = ".doc"
                        elif att_bytes.startswith(b"MZ"):
                            ext_guess = ".exe"
                        elif att_bytes.startswith(b"%PDF"):
                            ext_guess = ".pdf"
                        clean_fname = f"unnamed_mime_part_{part_idx}{ext_guess}"
                        sections.append(f"【重要警告：隠しMIMEパート検知】ファイル名ヘッダが欠落したバイナリパート（{len(att_bytes):,} bytes）を復元しました。")

                    dest = save_dir / clean_fname
                    dest.write_bytes(att_bytes)
                    attachment_paths.append(dest)

        # 4. フォールバック：MIME構造の破損やHTMLスマグリングで埋もれた巨大Base64ブロックを直接救出
        if not attachment_paths:
            raw_text = raw_bytes.decode("latin-1", errors="ignore")
            # 改行を含めて連続する10KB以上のBase64塊を検索
            b64_blocks = re.findall(r'(?:[A-Za-z0-9+/]{60,}[\r\n]+){150,}[A-Za-z0-9+/=]{1,80}', raw_text)
            for idx, blk in enumerate(b64_blocks, 1):
                compact_b64 = re.sub(r'[\r\n\s]', '', blk)
                try:
                    decoded = base64.b64decode(compact_b64, validate=False)
                    if len(decoded) >= 4096:
                        save_dir.mkdir(parents=True, exist_ok=True)
                        ext_guess = ".bin"
                        if decoded.startswith(b"PK\x03\x04"):
                            ext_guess = ".office_or_zip"
                        elif decoded.startswith(b"\xd0\xcf\x11\xe0"):
                            ext_guess = ".doc"
                        elif decoded.startswith(b"MZ"):
                            ext_guess = ".exe"
                        dest = save_dir / f"rescued_base64_{idx}{ext_guess}"
                        dest.write_bytes(decoded)
                        attachment_paths.append(dest)
                        sections.append(
                            f"【重要警告：非標準Base64ペイロード救出】メール末尾・HTML等に埋め込まれていた巨大Base64データ（{len(decoded):,} bytes）を自動復元しました。"
                        )
                except Exception:
                    pass

        if attachment_paths:
            att_summary = [f"  - {p.name} ({p.stat().st_size:,} bytes) / SHA256: {calculate_sha256(p)}" for p in attachment_paths]
            sections.append("【抽出・復元された添付/内包ファイル】\n" + "\n".join(att_summary))

    except Exception as e:
        sections.append(f"【EML 解析エラー】{e}")

    return "\n\n".join(sections), list(set(found_iocs))[:5], attachment_paths

# ==========================================
# フェーズ2：バイナリ解析モジュール (Capa + FLOSS + ILSpy/Ghidra連携)
# ==========================================
def is_dotnet_assembly(file_path: Path) -> bool:
    """PEファイルが .NET アセンブリ（CLRメタデータを持つか）を簡易判定する"""
    try:
        data = file_path.read_bytes()
        if not data.startswith(b"MZ"):
            return False
        if b"BSJB" in data and (b"mscorlib" in data or b"System.Runtime" in data or b"_CorExeMain" in data or b"_CorDllMain" in data):
            return True
    except Exception:
        pass
    return False

def run_deep_decompile_script(file_path: Path) -> str:
    """バイナリ種別に応じて analyze_dotnet.py または analyze_ghidra.py を自動実行しレポート抜粋を返す"""
    is_dotnet = is_dotnet_assembly(file_path)
    target_script = DOTNET_SCRIPT if is_dotnet else GHIDRA_SCRIPT
    tool_label = ".NET (ILSpy)" if is_dotnet else "Ghidra"
    report_prefix = "dotnet_report_" if is_dotnet else "ghidra_report_"

    if not target_script.exists():
        return f"【{tool_label} 連携スキップ】スクリプトが見つかりません: {target_script.name}"

    print(f"  -> [Deep Analysis] {tool_label} 詳細逆コンパイル解析 ({target_script.name}) を起動中...")
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    before_files = set(REPORTS_DIR.glob(f"{report_prefix}*.md"))

    try:
        timeout_sec = 300 if is_dotnet else 900
        proc = subprocess.run(
            [sys.executable, str(target_script), str(file_path)],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec
        )

        after_files = set(REPORTS_DIR.glob(f"{report_prefix}*.md"))
        new_files = sorted(after_files - before_files, key=lambda p: p.stat().st_mtime, reverse=True)

        if new_files:
            latest_report = new_files[0]
            content = latest_report.read_text(encoding="utf-8", errors="replace")
            body = content.split("---", 1)[-1].strip() if "---" in content else content
            return f"【{tool_label} 自動逆コンパイル＆AIコード解析結果 ({latest_report.name})】\n{body[:2000]}"
        else:
            err_hint = (proc.stderr or proc.stdout or "").strip()[-400:]
            return f"【{tool_label} 解析警告】レポートが生成されませんでした。\n詳細: {err_hint}"

    except subprocess.TimeoutExpired:
        all_clues_text, _ = extract_all_binary_clues(file_path)
        chunked_txt = analyze_large_text_in_chunks(file_path.name, all_clues_text)
        return f"【{tool_label} タイムアウト】逆コンパイルが制限時間を超えたため、チャンク分割連続解析へ切り替えました。\n\n{chunked_txt}"
    except Exception as e:
        return f"【{tool_label} 連携エラー】{e}"

#==========================================
# Go バイナリ判定＆高速解析関数（大型ファイル対応追加）
#==========================================
def measure_exec_code_bytes(bin_path: Path) -> int:
    import struct
    raw = bin_path.read_bytes()
    if raw.startswith(b"MZ") and len(raw) > 0x40:
        pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
        if raw[pe_off:pe_off+4] == b"PE\x00\x00":
            sec_cnt = struct.unpack_from("<H", raw, pe_off + 6)[0]
            opt_sz = struct.unpack_from("<H", raw, pe_off + 20)[0]
            sec_tbl = pe_off + 24 + opt_sz
            total_exec = 0
            for idx in range(sec_cnt):
                off = sec_tbl + idx * 40
                if off + 40 <= len(raw):
                    vsz, rsz, ch = struct.unpack_from("<II20xI", raw, off + 8)
                    if ch & 0x20000020:
                        total_exec += max(vsz, rsz)
            return total_exec
    if raw.startswith(b"\x7fELF") and len(raw) >= 64 and raw[4] == 2:
        shoff, _, ehent, ehnum = struct.unpack_from("<Q6xHHH", raw, 40)
        total_exec = 0
        for idx in range(ehnum):
            off = shoff + idx * ehent
            if off + 64 <= len(raw):
                flags, _, sz = struct.unpack_from("<Q8xQ8xQ", raw, off + 8)
                if flags & 0x4:
                    total_exec += sz
        return total_exec
    return 0

def scan_large_binary_iocs(bin_path: Path, note: str) -> tuple[str, list[tuple[str, str]]]:
    raw = bin_path.read_bytes()
    out_lines = [f"【軽量高速スキャン切替】{note}"]
    net_list = []
    urls, ips, paths, behavior_strs = set(), set(), set(), set()
    skip_doms = ("golang.org", "go.dev", "w3.org", "ubuntu.com", "snapcraft.io", "gnu.org")
    # 動作の手がかりになるキーワード（HTTPヘッダ、コマンド、暗号、スキャン、エラー文など）
    clue_pattern = re.compile(
        r'(HTTP/1\.|User-Agent:|Authorization:|/bin/sh|cmd\.exe|powershell|'
        r'scan|danger|hash|malware|virus|update|download|upload|connect|socket|'
        r'password|token|secret|decrypt|encrypt|inject|exec|chmod|crontab|systemctl)',
        re.IGNORECASE
    )

    for tok in re.findall(rb"[\x20-\x7e]{6,180}", raw):
        s = tok.decode("ascii", "ignore").strip()
        for u in re.findall(r"https?://[^\s'\"<>\\]+", s):
            if not any(d in u.lower() for d in skip_doms):
                urls.add(u)
                for dm in re.findall(r"https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})", u):
                    net_list.append(("domain", dm))
        for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", s):
            if not ip.startswith(("127.", "0.", "255.", "192.168.", "10.")):
                ips.add(ip)
                net_list.append(("ip", ip))
        if any(p in s for p in ("/var/log/", "/etc/", "/tmp/", "/var/tmp/", "C:\\Windows\\", "AppData\\")) and len(s) < 110:
            paths.add(s)
        elif 8 <= len(s) <= 120 and clue_pattern.search(s):
            # 64文字の純粋なSHA256ハッシュ値の羅列（DBデータ）はノイズになるため除外
            if not re.fullmatch(r'[0-9a-fA-F]{32,128}', s):
                behavior_strs.add(s)

    if urls:
        out_lines.append("【抽出URL】\n" + "\n".join(f"  - `{u}`" for u in sorted(urls)[:20]))
    if ips:
        out_lines.append("【抽出IP】\n" + "\n".join(f"  - `{i}`" for i in sorted(ips)[:15]))
    if paths:
        out_lines.append("【参照パス】\n" + "\n".join(f"  - `{p}`" for p in sorted(paths)[:15]))
    if behavior_strs:
        out_lines.append("【抽出された挙動・通信・処理関連文字列】\n" + "\n".join(f"  - `{b}`" for b in sorted(behavior_strs)[:25]))
    return "\n\n".join(out_lines), list(set(net_list))[:5]

#==========================================
# 全量抽出＋チャンク分割版
#==========================================
def extract_all_binary_clues(bin_path: Path) -> tuple[str, list[tuple[str, str]]]:
    """3.5MB超の巨大コードバイナリから、URL・IP・パス・挙動関連文字列を全量抽出する（チャンク分割解析用）"""
    raw = bin_path.read_bytes()
    net_list = []
    urls, ips, paths, behavior_strs = set(), set(), set(), set()

    skip_doms = ("golang.org", "go.dev", "w3.org", "ubuntu.com", "snapcraft.io", "gnu.org", "microsoft.com", "adobe.com")
    clue_pattern = re.compile(
        r'(HTTP/1\.|User-Agent:|Authorization:|/bin/sh|cmd\.exe|powershell|oauth2|'
        r'scan|danger|hash|malware|virus|update|download|upload|connect|socket|socks5|'
        r'password|token|secret|decrypt|encrypt|inject|exec|chmod|crontab|systemctl|crypto/)',
        re.IGNORECASE
    )

    for tok in re.findall(rb"[\x20-\x7e]{6,180}", raw):
        s = tok.decode("ascii", "ignore").strip()
        for u in re.findall(r"https?://[^\s'\"<>\\]+", s):
            if not any(d in u.lower() for d in skip_doms):
                urls.add(u)
                for dm in re.findall(r"https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})", u):
                    net_list.append(("domain", dm))
        for ip in re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", s):
            if not ip.startswith(("127.", "0.", "255.", "192.168.", "10.")):
                ips.add(ip)
                net_list.append(("ip", ip))
        if any(p in s for p in ("/var/log/", "/etc/", "/tmp/", "/var/tmp/", "/root/", "C:\\Windows\\", "AppData\\")) and len(s) < 120:
            paths.add(s)
        elif 8 <= len(s) <= 140 and clue_pattern.search(s):
            # 純粋なハッシュ値の羅列（DBデータ）は除外
            if not re.fullmatch(r'[0-9a-fA-F]{32,128}', s):
                behavior_strs.add(s)

    blocks = []
    if urls:
        blocks.append("【抽出URL一覧】\n" + "\n".join(f"- {u}" for u in sorted(urls)[:60]))
    if ips:
        blocks.append("【抽出IPアドレス一覧】\n" + "\n".join(f"- {i}" for i in sorted(ips)[:40]))
    if paths:
        blocks.append("【抽出システム・ログパス一覧】\n" + "\n".join(f"- {p}" for p in sorted(paths)[:60]))
    if behavior_strs:
        blocks.append("【抽出された挙動・通信・処理関連文字列】\n" + "\n".join(f"- {b}" for b in sorted(behavior_strs)[:120]))

    return "\n\n".join(blocks), list(set(net_list))[:5]


def analyze_large_text_in_chunks(file_name: str, full_text: str, chunk_size: int = 3800, max_chunks: int = 6) -> str:
    """長大な抽出テキストをチャンク分割し、Gemma 4 で連続解析（Map-Reduce要約）を行う"""
    if not full_text.strip():
        return tr("（抽出可能な特徴文字列が見つかりませんでした）", "(No extractable characteristic strings found)")

    chunks = [full_text[i:i + chunk_size] for i in range(0, len(full_text), chunk_size)]
    total_chunks = len(chunks)
    target_chunks = chunks[:max_chunks]

    print(tr(f"  -> [Chunk Analysis] 全 {len(full_text):,} 文字を {len(target_chunks)} チャンク（全 {total_chunks} 分割中）で連続解析します...", f"  -> [Chunk Analysis] Analyzing {len(full_text):,} chars across {len(target_chunks)} chunk(s) (of {total_chunks} total)..."))

    chunk_summaries = []
    for idx, chunk_text in enumerate(target_chunks, 1):
        print(tr(f"     * チャンク {idx}/{len(target_chunks)} を AI 解析中...", f"     * Analyzing chunk {idx}/{len(target_chunks)} with AI..."), end="", flush=True)
        chunk_prompt = f"""
あなたはマルウェア解析エンジニアです。以下は検体 `{file_name}` から抽出された文字列データの一部（パート {idx}/{len(target_chunks)}）です。
このパートに含まれる「悪性・不審な挙動、外部通信先（URL/IP）、機密パスへのアクセス、コマンド実行、暗号化処理、または正規ツールとしての特徴」だけを、**元データにある文字列を `` で引用しながら簡潔な箇条書き（最大5行）**で抽出してください。
特に注目すべき挙動がない場合は「特筆すべき不審要素なし」とだけ答えてください。余計な前置きは不要です。

=== 解析データ (パート {idx}/{len(target_chunks)}) ===
{chunk_text}
"""
        if LANG_MODE == "en":
            chunk_prompt = (
                f"You are a malware analysis engineer. Below is part {idx}/{len(target_chunks)} of extracted string data from `{file_name}`.\n"
                f"Extract ONLY malicious/suspicious behaviors, external C2 endpoints (URLs/IPs), sensitive path access, command execution, encryption, or legitimate tool traits in concise bullet points (max 5 lines), quoting exact strings from the input using backticks.\n"
                f"If there is nothing noteworthy, reply ONLY with 'No notable suspicious indicators'. Omit greetings.\n\n"
                f"=== Analysis Data (Part {idx}/{len(target_chunks)}) ===\n{chunk_text}\n"
            )
        try:
            res = ollama.chat(
                model=MODEL_NAME,
                messages=[{'role': 'user', 'content': chunk_prompt}],
                stream=False,
                options={'temperature': 0.1, 'num_ctx': 8192}
            )
            summary = res.get('message', {}).get('content', '').strip()
            print(tr(" 完了", " Done"))
            if summary and "特筆すべき不審要素なし" not in summary:
                chunk_summaries.append(f"■ パート {idx}/{len(target_chunks)} 抽出要点:\n{summary}")
        except Exception as e:
            print(f" エラー ({e})")
            chunk_summaries.append(f"■ パート {idx}/{len(target_chunks)} 解析エラー: {e}")

    header = (
        tr("【チャンク分割連続解析サマリー】\n", "[Chunked Sequential Analysis Summary]\n") +
        f"- 対象データ総量: {len(full_text):,} 文字（{chunk_size:,} 文字 × {len(target_chunks)} チャンクを網羅解析）\n"
    )
    if total_chunks > max_chunks:
        header += f"- ※ データが極めて大きいため先頭 {max_chunks} チャンク（{max_chunks * chunk_size:,} 文字分）まで解析しました。\n"

    if not chunk_summaries:
        return header + "\n全チャンクをスキャンしましたが、明確な悪性指標は検出されませんでした。"

    return header + "\n" + "\n\n".join(chunk_summaries)

# ==========================================
# チャンク分割連続解析対応版
# ==========================================
def run_binary_analysis(file_path: Path, allow_deep_decompile: bool = True) -> tuple[str, list[tuple[str, str]]]:
    exec_bytes = measure_exec_code_bytes(file_path)
    THRESHOLD_3_5MB = int(3.5 * 1024 * 1024)  # 3,670,016 bytes

    # 1. コード部分が 3.5MB を超える場合はチャンク分割連続解析に切り替え
    if exec_bytes > THRESHOLD_3_5MB:
        mb = exec_bytes / (1024 * 1024)
        print(tr(f"  -> [Phase 2] 実行コード領域が 3.5MB 超 ({mb:.2f}MB) のため、チャンク分割連続解析モードへ切り替えます...", f"  -> [Phase 2] Executable code section exceeds 3.5MB ({mb:.2f}MB); switching to chunked sequential analysis mode..."))
        all_clues_text, net_iocs = extract_all_binary_clues(file_path)
        chunked_summary = analyze_large_text_in_chunks(file_path.name, all_clues_text)
        report_block = (
            f"【大容量コードバイナリ解析モード（.text 領域: {mb:.2f} MB > 3.5 MB）】\n"
            f"※ 実行コード領域が 3.5MB を超えているため、タイムアウトを回避し全量テキスト抽出＋チャンク分割連続解析を実行しました。\n\n"
            f"{chunked_summary}"
        )
        return report_block, net_iocs

    results = []
    found_network_iocs = []

    print("  -> [Phase 2] Capa による機能特定を実行中...")
    try:
        proc = subprocess.run([CAPA_CMD, str(file_path)], capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=180)
        capa_out = "\n".join([l.rstrip() for l in proc.stdout.splitlines() if l.strip()])
        if capa_out:
            results.append(f"【Capa 機能一覧】\n{capa_out[:1800]}")
        elif proc.stderr:
            results.append(f"【Capa メッセージ】\n{proc.stderr[:400]}")
    except subprocess.TimeoutExpired:
        print("  -> [!] Capa がタイムアウトしたため、全量抽出＋チャンク分割連続解析へ自動切替します...")
        all_clues_text, net_iocs = extract_all_binary_clues(file_path)
        return analyze_large_text_in_chunks(file_path.name, all_clues_text), net_iocs
    except Exception as e:
        results.append(f"【Capa エラー】{e}")

    print("  -> [Phase 2] FLOSS による難読化文字列・IoC抽出を実行中...")
    try:
        proc = subprocess.run([FLOSS_CMD, "-n", "6", str(file_path)], capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=240)
        floss_out = proc.stdout
        sections = floss_out.split("FLOSS ")
        floss_blocks = []

        for sec in sections:
            if any(sec.startswith(p) for p in ["DECODED STRINGS", "STACK STRINGS", "TIGHT STRINGS"]):
                lines = [l.strip() for l in sec.splitlines() if l.strip() and not l.startswith("---")]
                if len(lines) > 1:
                    header_title = next(iter(lines), "STRINGS")
                    floss_blocks.append(f"【FLOSS {header_title}】\n" + "\n".join(lines[1:30]))

        ioc_pattern = re.compile(
            r'(https?://[^\s\'"<>]+|\b(?:\d{1,3}\.){3}\d{1,3}\b|'
            r'\.exe\b|\.dll\b|\.ps1\b|\.sh\b|cmd\.exe|powershell|/bin/sh|'
            r'CreateRemoteThread|VirtualAlloc|WriteProcessMemory)',
            re.IGNORECASE
        )
        static_iocs = []
        for line in floss_out.splitlines():
            clean_l = line.strip()
            if 6 <= len(clean_l) <= 180 and ioc_pattern.search(clean_l):
                if clean_l not in static_iocs:
                    static_iocs.append(clean_l)
                for ip_match in re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', clean_l):
                    if not ip_match.startswith(("127.", "0.", "192.168.", "10.")):
                        found_network_iocs.append(("ip", ip_match))
                for dom_match in re.findall(r'https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})', clean_l):
                    found_network_iocs.append(("domain", dom_match))

        if static_iocs:
            floss_blocks.append("【抽出されたIoC・重要文字列】\n" + "\n".join(static_iocs[:40]))

        if floss_blocks:
            results.append("\n\n".join(floss_blocks))

    except subprocess.TimeoutExpired:
        print("  -> [!] FLOSS がタイムアウトしたため、全量抽出＋チャンク分割連続解析へ自動切替します...")
        all_clues_text, net_iocs = extract_all_binary_clues(file_path)
        return analyze_large_text_in_chunks(file_path.name, all_clues_text), net_iocs
    except Exception as e:
        results.append(f"【FLOSS エラー】{e}")

    # 単体投入(depth==0)のときのみ ILSpy / Ghidra を起動し、アーカイブ内包ファイルの多重起動を防ぐ
    if allow_deep_decompile:
        deep_report = run_deep_decompile_script(file_path)
        if deep_report:
            results.append(deep_report)
    else:
        results.append(
            f"【詳細逆コンパイル待機】アーカイブ等から抽出されたバイナリのため、Ghidra/ILSpy の自動多重起動をスキップしました。\n"
            f"詳細解析が必要な場合は、保存先 `{file_path}` を解析batへ個別にドラッグ＆ドロップしてください。"
        )

    return "\n\n".join(results), list(set(found_network_iocs))[:5]

# ==========================================
# フェーズ4：Office 文書解析モジュール (oletools + OOXML)
# ==========================================
def run_office_analysis(file_path: Path) -> tuple[str, list[tuple[str, str]], list[Path]]:
    sections = []
    found_network_iocs = []
    saved_binary_drops = []
    safe_stem = re.sub(r'[\\/:*?"<>|]', '_', file_path.stem)[:40]

    if zipfile.is_zipfile(file_path):
        external_urls = []
        body_texts = []
        media_files = []
        embedded_bins = []
        try:
            with zipfile.ZipFile(file_path, 'r') as zf:
                for name in zf.namelist():
                    if name.endswith('.rels'):
                        try:
                            root = ET.fromstring(zf.read(name))
                            for elem in root.iter():
                                target = elem.attrib.get('Target', '')
                                mode = elem.attrib.get('TargetMode', '')
                                if mode == 'External' or target.startswith(('http://', 'https://', 'ftp://', 'file://', '\\\\')):
                                    entry = f"[{name}] {target}"
                                    if entry not in external_urls:
                                        external_urls.append(entry)
                                    for dom in re.findall(r'https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})', target):
                                        found_network_iocs.append(("domain", dom))
                        except Exception:
                            pass

                    if name in ['word/document.xml', 'xl/sharedStrings.xml'] or name.startswith('ppt/slides/slide'):
                        try:
                            root = ET.fromstring(zf.read(name))
                            texts = [elem.text for elem in root.iter() if elem.text and elem.text.strip()]
                            body_texts.append(" ".join(texts))
                        except Exception:
                            pass

                    if '/media/' in name:
                        media_files.append(name)

                    if 'embeddings/' in name or name.lower().endswith(('.bin', '.ole', '.exe', '.dll')):
                        bin_bytes = zf.read(name)
                        if bin_bytes:
                            save_dir = DROPS_DIR / f"office_{safe_stem}"
                            save_dir.mkdir(parents=True, exist_ok=True)
                            clean_bname = Path(name).name
                            dest = save_dir / clean_bname
                            dest.write_bytes(bin_bytes)
                            saved_binary_drops.append(dest)
                            embedded_bins.append(f"  - {clean_bname} ({len(bin_bytes):,} bytes) / 保存先: {dest}")

            if external_urls:
                sections.append("【OOXML 外部リンク・テンプレート注入候補 (.rels)】\n" + "\n".join(f"  - {u}" for u in external_urls[:15]))
            if embedded_bins:
                sections.append("【OOXML 埋め込みバイナリオブジェクト】\n" + "\n".join(embedded_bins))
            if media_files:
                sections.append(f"【同梱メディアファイル】{len(media_files)} 件")
            if body_texts:
                joined = re.sub(r'\s+', ' ', " ".join(body_texts)).strip()
                sections.append(f"【文書本文テキスト抜粋】\n{joined[:800]}")
        except Exception as e:
            sections.append(f"【OOXML 構造解析エラー】{e}")

    print("  -> [Office] olevba で VBA マクロと暗号化・異常構造を解析中...")
    header = file_path.read_bytes()[:16]
    if header.startswith(b'{\\rtf'):
        sections.append("【警告】拡張子に関わらず、ファイルの実体は RTF 形式です（脆弱性悪用の可能性）。")
        try:
            proc_rtf = subprocess.run([sys.executable, "-m", "oletools.rtfobj", str(file_path)], capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=30)
            if proc_rtf.stdout.strip():
                sections.append(f"【rtfobj 結果】\n{proc_rtf.stdout.strip()[:1000]}")
        except Exception:
            pass

    try:
        proc = subprocess.run([sys.executable, "-m", "oletools.olevba", "--decode", str(file_path)], capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=60)
        out = proc.stdout.strip()
        err = proc.stderr.strip()
        if "Decrypt failed" in out or "Decrypt failed" in err:
            sections.append("【重要警告：暗号化ロック検知】このOffice文書はパスワード暗号化されており復号できません（Decrypt failed）。標的型攻撃で静的解析を回避する典型的な手口です。")
        elif out:
            trimmed = (out[:1200] + "\n...(中略)...\n" + out[-1200:]) if len(out) > 2400 else out
            sections.append(f"【olevba 解析結果】\n{trimmed}")
            for dom in re.findall(r'https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})', out):
                found_network_iocs.append(("domain", dom))
        elif err:
            sections.append(f"【構造異常/解析警告】olevba 実行時にエラー出力がありました（破損偽装やVBA Stompingの可能性）。\n詳細: {err[:400]}")
    except Exception as e:
        sections.append(f"【olevba 実行例外】{e}")

    return "\n\n".join(sections), list(set(found_network_iocs))[:5], saved_binary_drops

# ==========================================
# フェーズ4.5：PDF 文書解析モジュール (PyMuPDF + 構造スキャン)
# ==========================================
def run_pdf_analysis(file_path: Path) -> tuple[str, list[tuple[str, str]], list[Path]]:
    """PDF内の危険タグ(JS/OpenAction/Launch)・埋め込みURL・本文・添付ファイルを抽出する"""
    sections = []
    found_network_iocs = []
    saved_drops = []

    raw_bytes = file_path.read_bytes()

    risk_keywords = [
        b"/JavaScript", b"/JS", b"/OpenAction", b"/AA",
        b"/Launch", b"/URI", b"/EmbeddedFile", b"/RichMedia", b"/ObjStm"
    ]
    detected_tags = []
    for kw in risk_keywords:
        count = len(re.findall(re.escape(kw), raw_bytes))
        if count > 0:
            detected_tags.append(f"{kw.decode()}: {count}件")

    if detected_tags:
        sections.append("【PDF構造のタグ・機能検査】\n  - " + " / ".join(detected_tags))
        if any(k in raw_bytes for k in [b"/JavaScript", b"/JS", b"/Launch"]):
            sections.append("【重要警告】PDF内に JavaScript または外部起動コマンド(/Launch) が埋め込まれています。")
        else:
            sections.append("（※ JavaScriptや外部起動コマンド(/Launch)は検出されていません。/OpenActionや/URIのみの場合は通常のページ表示設定やリンクの可能性があります）")

    extracted_urls = set()
    body_texts = []
    embedded_js = []

    try:
        import pymupdf
        doc = pymupdf.open(file_path)

        if doc.embfile_count() > 0:
            safe_stem = re.sub(r'[\\/:*?"<>|]', '_', file_path.stem)[:40]
            save_dir = DROPS_DIR / f"pdf_{safe_stem}"
            save_dir.mkdir(parents=True, exist_ok=True)
            drop_lines = []

            for i in range(doc.embfile_count()):
                info = doc.embfile_info(i)
                fname = Path(info.get("filename") or f"embedded_{i}.bin").name
                fbytes = doc.embfile_get(i)
                dest = save_dir / fname
                dest.write_bytes(fbytes)
                fhash = calculate_sha256(dest)
                drop_lines.append(f"  - {fname} ({len(fbytes):,} bytes) / SHA256: {fhash} / 保存先: {dest}")
                saved_drops.append(dest)

            sections.append("【PDF内の埋め込み添付ファイル】\n" + "\n".join(drop_lines))

        for page_num in range(min(len(doc), 10)):
            page = doc[page_num]
            txt = page.get_text("text").strip()
            if txt:
                body_texts.append(txt)

            for link in page.get_links():
                uri = link.get("uri")
                if uri:
                    extracted_urls.add(uri)

        for xref in range(1, doc.xref_length()):
            try:
                xref_str = doc.xref_object(xref)
                if "/JavaScript" in xref_str or "/JS" in xref_str:
                    embedded_js.append(xref_str[:600])
            except Exception:
                pass

        doc.close()

    except ImportError:
        sections.append("（※ PyMuPDF 未導入のため生バイナリからURL・テキストを簡易抽出します。`pip install pymupdf` で精度が向上します）")
    except Exception as e:
        sections.append(f"【PDF解析警告】{e}")

    for raw_url in re.findall(rb'https?://[^\s\'"<>()\[\]]+', raw_bytes):
        try:
            u_str = raw_url.decode('utf-8', errors='ignore').rstrip('.,;)')
            if len(u_str) >= 10:
                extracted_urls.add(u_str)
        except Exception:
            pass

    if extracted_urls:
        url_list = sorted(extracted_urls)[:20]
        sections.append("【PDF内の抽出URL（フィッシング誘導・外部通信候補）】\n" + "\n".join(f"  - {u}" for u in url_list))
        for u in url_list:
            if any(x in u.lower() for x in ["://adobe.com", "www.w3.org", "purl.org"]):
                continue
            for dom in re.findall(r'https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})', u):
                found_network_iocs.append(("domain", dom))

    if embedded_js:
        sections.append("【抽出されたPDF内JavaScriptオブジェクト】\n" + "\n---\n".join(embedded_js[:3]))

    if body_texts:
        joined_text = re.sub(r'\s+', ' ', " ".join(body_texts)).strip()
        sections.append(f"【PDF本文テキスト抜粋】\n{joined_text[:1000]}")

    return "\n\n".join(sections), list(set(found_network_iocs))[:5], saved_drops

# ==========================================
# フェーズ4.6：Android APK 解析モジュール
# ==========================================
def run_apk_analysis(file_path: Path) -> tuple[str, list[tuple[str, str]]]:
    sections, net_iocs = [], []
    perms = {"RECEIVE_SMS", "READ_SMS", "SEND_SMS", "BIND_ACCESSIBILITY_SERVICE", "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES"}
    apis = ("DexClassLoader", "InMemoryDexClassLoader", "loadClass", "getDeviceId", "SmsManager", "Runtime;->exec", "System;->load")
    hit_p, hit_a, hit_u = set(), set(), set()
    suspicious_res, native_libs = [], []

    safe_stem = re.sub(r'[\\/:*?"<>|]', '_', file_path.stem)[:40]
    save_dir = DROPS_DIR / f"apk_{safe_stem}"

    with zipfile.ZipFile(file_path, 'r') as zf:
        if 'AndroidManifest.xml' in zf.namelist():
            m = zf.read('AndroidManifest.xml')
            hit_p = {p for p in perms if p.encode() in m or p.encode('utf-16le') in m}

        for n in zf.namelist():
            if n.endswith('.dex'):
                d = zf.read(n)
                hit_a.update(a for a in apis if a.encode() in d)
                for u in re.findall(rb'https?://[^\x00-\x1f\s\'"<>]+', d):
                    us = u.decode('utf-8', 'ignore')
                    if not any(x in us for x in ("android.com", "w3.org", "googleapis.com")):
                        hit_u.add(us)

            # 1. ネイティブライブラリ (.so) のリストアップ
            elif n.startswith('lib/') and n.endswith('.so'):
                native_libs.append(n)

            # 2. assets/ や res/raw/ 内の隠しペイロード・高エントロピーファイル検査
            elif n.startswith(('assets/', 'res/raw/')) and not n.endswith('/'):
                data = zf.read(n)
                if len(data) < 256:
                    continue
                head = data[:8]
                # 拡張子偽装された DEX / APK(ZIP) / ELF を検知
                hidden_type = ""
                if head.startswith(b'dex\n'):
                    hidden_type = "隠しDEXファイル (Dalvik Executable)"
                elif head.startswith(b'PK\x03\x04'):
                    hidden_type = "隠しAPK / ZIPアーカイブ"
                elif head.startswith(b'\x7fELF'):
                    hidden_type = "隠しネイティブバイナリ (ELF)"
                else:
                    # 暗号化・難読化ペイロードの疑い（テキスト変換後のエントロピーで簡易判定）
                    sample_str = data[:4096].decode('latin-1')
                    ent = calculate_entropy(sample_str)
                    if ent > 7.2 and not n.lower().endswith(('.png', '.jpg', '.jpeg', '.webp', '.ogg', '.mp3', '.mp4', '.ttf', '.woff2')):
                        hidden_type = f"高エントロピー暗号化データ疑い (Entropy: {ent:.2f})"

                if hidden_type:
                    save_dir.mkdir(parents=True, exist_ok=True)
                    out_path = save_dir / Path(n).name
                    out_path.write_bytes(data)
                    suspicious_res.append(f"- `{n}` ({len(data):,} bytes) -> **{hidden_type}** / 保存先: `{out_path}`")

    if hit_p:
        sections.append("【APK危険権限】\n- " + "\n- ".join(sorted(hit_p)))
    if hit_a:
        sections.append("【DEX不審API】\n- " + "\n- ".join(sorted(hit_a)))
    if native_libs:
        sections.append(f"【同梱ネイティブライブラリ (.so)】全 {len(native_libs)} 件\n- " + "\n- ".join(native_libs[:10]))
    if suspicious_res:
        sections.append(
            "【重要警告：リソース/assets内の隠しペイロード検知】\n"
            "DEX本体ではなくリソース内に暗号化データや隠しバイナリが埋め込まれています（個別再解析推奨）：\n"
            + "\n".join(suspicious_res[:10])
        )
    if hit_u:
        urls = sorted(hit_u)[:15]
        sections.append("【DEX抽出URL】\n- " + "\n- ".join(urls))
        for u in urls:
            net_iocs.extend(("domain", dom) for dom in re.findall(r'https?://([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})', u))

    return "\n\n".join(sections), list(set(net_iocs))[:5]
# ==========================================
# フェーズ1：スクリプト解析モジュール (JS / PS1 / SH / BAT / LUA)
# ==========================================
def detect_script_type(file_path: Path, content: str) -> str:
    ext = file_path.suffix.lower()
    low = content.lower()
    if ext in ['.ps1', '.psm1'] or any(k in low for k in ['-enc', '-encodedcommand', 'invoke-expression', 'iex(', 'downloadstring', 'frombase64string']):
        return "powershell"
    # Lua判定は 'function(' を含むため、必ず jscript より先に判定する
    if ext in ['.lua', '.luac'] or (re.search(r'\blocal\s+[a-zA-Z0-9_]+\s*=', content) and any(k in low for k in ['end', 'then', 'string.char', 'loadstring', 'bit.', 'bit32.'])):
        return "lua"
    if ext in ['.js', '.jse', '.vbs', '.vbe', '.wsf'] or any(k in low for k in ['wscript.shell', 'activexobject', 'msxml2.xmlhttp', 'adodb.stream', 'function(', 'var ']):
        return "jscript"
    if ext in ['.sh', '.bash'] or any(k in low for k in ['#!/bin/sh', '#!/bin/bash', 'curl ', 'wget ', 'chmod +x', '/dev/tcp/']):
        return "shell"
    if ext in ['.bat', '.cmd'] or any(k in low for k in ['@echo off', 'setlocal', 'cmd.exe /c', 'cmd /c']):
        return "batch"
    if ext == '.py' or ('import ' in low and 'def ' in low):
        return "python"
    if ext == '.php' or '<?php' in low:
        return "php"
    return "unknown"

def decode_powershell(content: str) -> tuple[str, str]:
    decoded_parts = []
    cleaned = re.sub(r'`([a-zA-Z0-9])', r'\1', content)
    cleaned = re.sub(r"['\"]\s*\+\s*['\"]", "", cleaned)
    for cand in set(re.findall(r'[A-Za-z0-9+/]{32,}={0,2}', cleaned)):
        try:
            padded = cand + '=' * ((4 - len(cand) % 4) % 4)
            raw = base64.b64decode(padded, validate=True)
            text = ""
            try:
                u16 = raw.decode('utf-16le')
                if sum(c.isprintable() or c in '\n\r\t' for c in u16) / max(len(u16), 1) > 0.75:
                    text = u16
            except Exception:
                pass
            if not text:
                u8 = raw.decode('utf-8', errors='replace')
                if sum(c.isprintable() or c in '\n\r\t' for c in u8) / max(len(u8), 1) > 0.75:
                    text = u8
            if text:
                decoded_parts.append(text)
                cleaned = cleaned.replace(cand, "[DECODED_PS_PAYLOAD]")
        except Exception:
            continue
    return cleaned, "\n---\n".join(decoded_parts)

def decode_shell(content: str) -> tuple[str, str]:
    decoded_parts = []
    for cand in set(re.findall(r'[A-Za-z0-9+/]{32,}={0,2}', content)):
        try:
            padded = cand + '=' * ((4 - len(cand) % 4) % 4)
            raw = base64.b64decode(padded, validate=True)
            u8 = raw.decode('utf-8', errors='replace')
            if sum(c.isprintable() or c in '\n\r\t' for c in u8) / max(len(u8), 1) > 0.75:
                decoded_parts.append(u8)
        except Exception:
            continue
    return content, "\n---\n".join(decoded_parts)

def decode_batch(content: str) -> tuple[str, str]:
    """Windows バッチファイル(.bat/.cmd)のキャレット(^)難読化や変数置換を簡易展開する"""
    extracted_notes = []
    deobf = re.sub(r'\^([a-zA-Z0-9.:/\\_-])', r'\1', content)

    vars_map = {}
    for m in re.finditer(r'(?i)\bset\s+"?([a-zA-Z0-9_]+)=([^"\r\n&|]+)"?', deobf):
        k, v = m.group(1), m.group(2)
        if len(v) <= 60:
            vars_map[k.lower()] = v

    if vars_map:
        def repl_var(match):
            vname = match.group(1).lower()
            return vars_map.get(vname, match.group(0))
        expanded = re.sub(r'%([a-zA-Z0-9_]+)%', repl_var, deobf)
        if expanded != deobf:
            extracted_notes.append("【環境変数置換の展開結果】\n" + expanded[:1500])
            deobf = expanded

    ps_cmds = re.findall(r'(?i)(?:powershell|pwsh)[^\r\n&|]+', deobf)
    if ps_cmds:
        extracted_notes.append("【呼び出されている PowerShell コマンド】\n" + "\n".join(ps_cmds[:10]))

    return deobf, "\n\n".join(extracted_notes)

def decode_lua(content: str) -> tuple[str, str]:
    """難読化Luaスクリプトから長い文字列リテラルや復号ルーチン(末尾)・危険APIを抽出する"""
    notes = []
    long_strings = re.findall(r'["\']([A-Za-z0-9+/=_-]{80,})["\']', content)
    if long_strings:
        notes.append(f"【難読化ペイロード文字列を {len(long_strings)} 個検知】\n  - 最大長: {max(len(s) for s in long_strings):,} 文字\n  - 先頭サンプル: {long_strings[0][:120]}...")

    lua_apis = [k for k in ["loadstring", "load(", "dofile", "os.execute", "io.popen", "package.loadlib", "ffi.", "string.char", "string.byte", "bit.bxor", "bit32.bxor"] if k in content]
    if lua_apis:
        notes.append("【検知されたLua重要API・難読化関数】\n  - " + ", ".join(lua_apis))

    head_part = content[:1500]
    tail_part = content[-2000:] if len(content) > 1500 else ""
    combined_view = f"--- [先頭部分] ---\n{head_part}\n\n--- [末尾部分（復号・実行ロジック候補）] ---\n{tail_part}"
    return combined_view, "\n\n".join(notes)

def run_boxjs_emulation(file_path: Path, content: str) -> tuple[str, str, list[Path]]:
    print(f"  -> [SCRIPT] box-js エミュレーションを実行中 ({len(content):,} bytes)...")
    temp_dir = tempfile.mkdtemp(prefix="boxjs_triage_")
    valid_exts = ['.js', '.jse', '.vbs', '.vbe']
    ext = file_path.suffix.lower() if file_path.suffix.lower() in valid_exts else ".js"
    temp_sample = Path(temp_dir) / f"sample{ext}"
    shutil.copy2(file_path, temp_sample)

    extracted_info = []
    saved_binary_drops = []
    meta_files = {"IOC.json", "urls.json", "resources.json", "snippets.json", "active_urls.json", "analysis.log"}

    try:
        cmd = [
            BOXJS_CMD, str(temp_sample),
            "--output-dir", temp_dir,
            "--no-kill",
            "--no-shell-error",
            "--timeout", "60"
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding='utf-8', errors='replace', timeout=80, shell=True)
        if proc.stdout:
            extracted_info.append(f"【box-js 実行ログ】\n{proc.stdout[:1000]}")
        if proc.stderr and not proc.stdout:
            extracted_info.append(f"【box-js エラー出力】\n{proc.stderr[:600]}")

        for res_dir in Path(temp_dir).glob("*.results"):
            for json_name in ["urls.json", "active_urls.json", "IOC.json", "snippets.json", "resources.json"]:
                jf = res_dir / json_name
                if jf.exists():
                    data = jf.read_text(encoding='utf-8', errors='replace')
                    if data.strip() and data.strip() not in ["[]", "{}"]:
                        limit = 1600 if json_name in ["urls.json", "active_urls.json", "snippets.json"] else 1000
                        extracted_info.append(f"【{json_name}】\n{data[:limit]}")

            dropped = [f for f in res_dir.iterdir() if f.is_file() and f.name not in meta_files]
            if dropped:
                safe_stem = re.sub(r'[\\/:*?"<>|]', '_', file_path.stem)[:50]
                save_dir = DROPS_DIR / safe_stem
                save_dir.mkdir(parents=True, exist_ok=True)
                drop_lines = []

                for d_file in dropped:
                    d_hash = calculate_sha256(d_file)
                    d_size = d_file.stat().st_size
                    dest_path = save_dir / d_file.name
                    shutil.copy2(d_file, dest_path)
                    drop_lines.append(f"- {d_file.name} ({d_size:,} bytes) / SHA256: {d_hash} / 保存先: {dest_path}")

                    cat, _ = check_file_category(dest_path)
                    if cat in ("binary", "script", "office", "pdf", "archive", "cab"):
                        saved_binary_drops.append(dest_path)

                extracted_info.append("【抽出されたドロップファイル】\n" + "\n".join(drop_lines))
    except Exception as e:
        extracted_info.append(f"【box-js 注意】{e}")
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)

    compressed_content = compress_large_script(content)
    return compressed_content, "\n\n".join(extracted_info), saved_binary_drops

# ==========================================
# ハルシネーション対策
# ==========================================
def verify_report_grounding(report_md: str, raw_evidence: str) -> str:
    """AIレポート内のバッククォート引用要素が元ログ(raw_evidence)に実在するか機械的に検証する"""
    # バッククォートで囲まれた単語・識別子・URL等を抽出（短すぎる一般記号は除外）
    cited_tokens = set(re.findall(r'`([^`\n]{4,120})`', report_md))
    if not cited_tokens:
        return report_md

    raw_lower = raw_evidence.lower()
    unverified = []

    for token in sorted(cited_tokens):
        clean_t = token.strip()
        # 一般的な見出し語や日本語を含む説明フレーズはスキップ（英数字・記号の技術識別子のみ検査）
        if re.search(r'[ぁ-んァ-ヶ一-龠]', clean_t):
            continue
        # 括弧つき関数名 (例: CreateRemoteThread()) は括弧を外して照合
        core_t = clean_t.rstrip('()').lower()
        if len(core_t) < 4:
            continue
        if core_t not in raw_lower:
            unverified.append(clean_t)

    if not unverified:
        badge = tr("\n\n---\n> ✅ **自動整合性チェック合格:** レポート内の引用識別子はすべて元解析ログに実在することが確認されました。\n", "\n\n---\n> ✅ **Automated Grounding Check Passed:** All cited identifiers in the report were verified to exist in the raw analysis logs.\n")
        return report_md + badge

    warn_list = "\n".join(f"- `{item}`" for item in unverified[:15])
    if LANG_MODE == "en":
        warning_box = (
            f"\n\n---\n"
            f"### ⚠️ Automated Hallucination Warning (Unverified Identifiers)\n"
            f"The following identifiers were cited in the AI report, **but could not be directly verified in the raw tool outputs (GTI / Capa / FLOSS / Ghidra, etc.)**."
            f"Because this may be AI inference or hallucination, please verify against the raw logs before taking action.\n\n"
            f"{warn_list}\n"
        )
    else:
        warning_box = (
            f"\n\n---\n"
            f"### ⚠️ 自動ハルシネーション警告（元ログ未確認の記述）\n"
            f"以下の識別子はAIのレポート内で引用されていますが、**元の解析ツール出力（GTI / Capa / FLOSS / Ghidra等）からは直接確認できませんでした**。"
            f"AIによる推測・補完（ハルシネーション）の可能性があるため、そのまま鵜呑みにせず元ログを確認してください。\n\n"
            f"{warn_list}\n"
        )
    return report_md + warning_box

# ==========================================
# レポート保存（Markdown & HTML）
# ==========================================
def save_reports(file_path: Path, file_hash: str, gti_summary: str, report_md: str, coverage_note: str = ""):
    REPORTS_DIR.mkdir(parents=True, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    safe_stem = re.sub(r'[\\/:*?"<>|]', '_', file_path.stem)[:40]
    base_name = f"{safe_stem}_{timestamp}"

    md_path = REPORTS_DIR / f"{base_name}.md"
    html_path = REPORTS_DIR / f"{base_name}.html"

    cov_block = f"{coverage_note}\n\n" if coverage_note else ""
    header_md = (
        tr("# マルウェア自動トリアージ解析レポート\n\n", "# Automated Malware Triage Analysis Report\n\n") +
        f"- **{tr('解析日時:', 'Analysis Date:')}** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n"
        f"- **{tr('対象ファイル:', 'Target File:')}** `{file_path.name}`\n"
        f"- **SHA256:** `{file_hash}`\n\n"
        f"{cov_block}"
        + tr("### GTI 脅威インテリジェンス照会結果（生サマリー）\n", "### GTI Threat Intelligence Lookup Result (Raw Summary)\n") +
        f"{gti_summary}\n\n---\n\n"
    )

    full_md = header_md + report_md
    md_path.write_text(full_md, encoding='utf-8')

    try:
        import markdown
        body_html = markdown.markdown(full_md, extensions=['tables', 'fenced_code'])
    except ImportError:
        escaped = full_md.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        body_html = f"<pre style='white-space: pre-wrap; font-family: sans-serif;'>{escaped}</pre>"

    html_template = f"""<!DOCTYPE html>
<html lang="{LANG_MODE}">
<head>
<meta charset="UTF-8">
<title>{tr("解析レポート", "Analysis Report")} - {file_path.name}</title>
<style>
  body {{ font-family: "Meiryo", "Yu Gothic", sans-serif; line-height: 1.6; max-width: 900px; margin: 30px auto; padding: 20px; background: #f8f9fa; color: #212529; }}
  .container {{ background: #ffffff; padding: 30px; border-radius: 8px; box-shadow: 0 2px 8px rgba(0,0,0,0.08); }}
  h1 {{ border-bottom: 3px solid #0d6efd; padding-bottom: 10px; color: #0d6efd; }}
  h2, h3 {{ color: #343a40; margin-top: 24px; border-left: 4px solid #0d6efd; padding-left: 10px; }}
  code {{ background: #f1f3f5; padding: 2px 6px; border-radius: 4px; font-family: Consolas, monospace; color: #d63384; }}
  pre {{ background: #212529; color: #f8f9fa; padding: 15px; border-radius: 6px; overflow-x: auto; }}
  ul, ol {{ padding-left: 24px; }}
</style>
</head>
<body><div class="container">{body_html}</div></body>
</html>"""

    html_path.write_text(html_template, encoding='utf-8')
    print(tr("[*] レポートを自動保存しました:", "[*] Reports automatically saved:"))
    print(f"    - Markdown : {md_path}")
    print(f"    - HTML     : {html_path}")

    import webbrowser
    webbrowser.open(html_path.resolve().as_uri())
# ==========================================
# 単一ファイルの技術解析ヘルパー（再帰・連鎖呼び出し用）
# ==========================================
def analyze_single_artifact(artifact_path: Path, depth: int = 0) -> tuple[str, list[tuple[str, str]], bool]:
    """任意の1ファイルを解析し、(解析テキスト, 抽出IoCリスト, 悪性確定フラグ)を返す"""
    if depth > 5:
        return "（階層が深すぎるため自動展開を打ち切りました）", [], False

    cat, desc = check_file_category(artifact_path)
    art_hash = calculate_sha256(artifact_path)
    gti_txt, is_mal, _ = query_gti_file(art_hash)

    sections = [f"対象: {artifact_path.name} ({desc}) / SHA256: {art_hash}\n【GTI照会】\n{gti_txt}"]
    net_iocs = []
    child_files = []

    if cat == "binary":
        # depth == 0（単体直接投入）のときだけ Ghidra / ILSpy を許可する
        b_data, b_iocs = run_binary_analysis(artifact_path, allow_deep_decompile=(depth == 0))
        sections.append(b_data)
        net_iocs.extend(b_iocs)

    elif cat == "office":
        o_data, o_iocs, o_drops = run_office_analysis(artifact_path)
        sections.append(o_data)
        net_iocs.extend(o_iocs)
        child_files.extend(o_drops)

    elif cat == "pdf":
        print(f"  -> [PDF] PDFドキュメントの構造・リンク・埋め込みファイルを解析中...")
        p_data, p_iocs, p_drops = run_pdf_analysis(artifact_path)
        sections.append(p_data)
        net_iocs.extend(p_iocs)
        child_files.extend(p_drops)

    elif cat == "apk":
        print(f"  -> [APK] AndroidManifest権限とDEXコード内URL・APIを解析中...")
        a_data, a_iocs = run_apk_analysis(artifact_path)
        sections.append(a_data)
        net_iocs.extend(a_iocs)

    elif cat in ("zip", "archive"):
        print(f"  -> [ZIP] アーカイブを展開中: {artifact_path.name}")
        z_data, z_files = extract_zip_archive(artifact_path)
        sections.append(z_data)
        child_files.extend(z_files)

    elif cat == "cab":
        print(f"  -> [CAB] Cabinet アーカイブを展開中: {artifact_path.name}")
        c_data, c_files = extract_cab_archive(artifact_path)
        sections.append(c_data)
        child_files.extend(c_files)

    elif cat == "7z_archive":
        print(f"  -> [7-Zip] RAR/7z/ISO/TXZ アーカイブを展開中: {artifact_path.name}")
        z7_data, z7_files = extract_7z_archive(artifact_path)
        sections.append(z7_data)
        child_files.extend(z7_files)

    elif cat == "unsupported":
        xor_msg, xor_file = try_auto_xor_decrypt(artifact_path)
        if xor_msg and xor_file:
            print(f"  -> [XOR] 暗号化コンテナを自動復号しました: {xor_file.name}")
            sections.append(xor_msg)
            child_files.append(xor_file)

    elif cat == "script":
        raw_bytes = artifact_path.read_bytes()
        content = raw_bytes.decode('utf-16', errors='replace') if raw_bytes.startswith((b'\xff\xfe', b'\xfe\xff')) else raw_bytes.decode('utf-8', errors='replace')
        s_type = detect_script_type(artifact_path, content)
        if s_type != "unknown":
            cleaned, ext_data = content, ""
            if s_type == "powershell":
                cleaned, ext_data = decode_powershell(content)
            elif s_type == "jscript":
                cleaned, ext_data, js_drops = run_boxjs_emulation(artifact_path, content)
                child_files.extend(js_drops)
            elif s_type == "shell":
                cleaned, ext_data = decode_shell(content)
            elif s_type == "batch":
                cleaned, ext_data = decode_batch(content)
            elif s_type == "lua":
                cleaned, ext_data = decode_lua(content)
            sections.append(f"【スクリプト種別: {s_type.upper()}】\n{cleaned[:2500]}")
            if ext_data:
                sections.append(f"【抽出・デコードデータ】\n{ext_data[:1500]}")
        else:
            ent = calculate_entropy(content[:5000])
            # Lua バイトコードVM難読化（Luraph/FiOne/IronBrew系）の特徴検知
            is_lua_vm = ("local " in content[:200] and ("coroutine" in content[-3000:] or "getfenv" in content[-3000:] or "setmetatable" in content[-3000:]))
            vm_note = ""
            if is_lua_vm:
                vm_note = (
                    "【重要検知：Lua VM（仮想マシン）高度難読化パッカー】\n"
                    "このファイルは独自VM上でバイトコードをメモリ展開・実行する高度難読化ローダー（Luraph/FiOne系）です。\n"
                    "静的解析での完全復号は困難なため、同一フォルダに抽出された正規EXE/DLLとセットで隔離環境（Windows Sandbox + FakeNet-NG）にて動的解析することを強く推奨します。\n"
                )
            sections.append(
                f"【未知テキスト / 難読化スクリプト検知】エントロピー: {ent:.2f}\n"
                f"{vm_note}"
                f"【コード先頭抜粋】\n{content[:800]}\n"
                f"【コード末尾（実行ルーチン）抜粋】\n{content[-1000:]}"
            )

    # 多段アーカイブ・XOR解除後のファイル(depth >= 1)も再帰的に展開・保存する
    if child_files and depth >= 1:
        for ch in child_files[:6]:
            print(f"  -> [再帰展開 depth={depth+1}] {ch.name} を確認中...")
            ch_data, ch_iocs, ch_mal = analyze_single_artifact(ch, depth=depth + 1)
            sections.append(f"--- 内部抽出ファイル ({ch.name}) ---\n{ch_data[:1200]}")
            net_iocs.extend(ch_iocs)
            if ch_mal:
                is_mal = True

    return "\n\n".join(sections), list(set(net_iocs))[:5], is_mal
# ==========================================
# メイン統合オーケストレーター
# ==========================================
def run_full_pipeline(target_path_str: str):
    file_path = Path(target_path_str)
    if not file_path.exists() or not file_path.is_file():
        print(f"[エラー] ファイルが見つかりません: {file_path}")
        return

    file_size = file_path.stat().st_size
    file_hash = calculate_sha256(file_path)

    print("=" * 65)
    print(tr("[*] 統合自動解析パイプライン v3 開始", "[*] Integrated Automated Analysis Pipeline v3 Started"))
    print(f"[*] {tr('対象ファイル', 'Target File')} : {file_path.name} ({file_size:,} bytes)")
    print(f"[*] SHA256       : {file_hash}")
    print("=" * 65)

    category, cat_desc = check_file_category(file_path)
    print(f"[*] {tr('カテゴリ判定', 'Category')}     : {category.upper()} ({cat_desc})")

    if category == "unsupported":
        print(f"\n[解析中断] {cat_desc}")
        return

    print(tr("[*] [Phase 3] GTI API に初期ハッシュを照会中...", "[*] [Phase 3] Querying initial file hash on GTI API..."))
    gti_summary, is_gti_malicious, extra_gti_iocs = query_gti_file(file_hash)

    if is_gti_malicious:
        print(tr("  -> [!] GTI により悪性脅威として確認されました。", "  -> [!] Confirmed as a malicious threat by GTI."))

    technical_sections = []
    network_iocs = list(extra_gti_iocs)
    child_artifacts = []

    if category == "eml":
        print("[*] [EML] 電子メールのヘッダ・本文URL・添付ファイルを解析中...")
        eml_data, eml_iocs, eml_attachments = parse_eml_file(file_path)
        technical_sections.append(eml_data)
        network_iocs.extend(eml_iocs)
        child_artifacts.extend(eml_attachments)
    elif category in ("zip", "archive"):
        print("[*] [ZIP] アーカイブを展開中...")
        zip_data, zip_files = extract_zip_archive(file_path)
        technical_sections.append(zip_data)
        child_artifacts.extend(zip_files)
    elif category == "cab":
        print("[*] [CAB] Cabinet アーカイブを展開中...")
        cab_data, cab_files = extract_cab_archive(file_path)
        technical_sections.append(cab_data)
        child_artifacts.extend(cab_files)
    elif category == "7z_archive":
        print("[*] [7-Zip] RAR/7z/ISO/TXZ アーカイブを展開中...")
        z7_data, z7_files = extract_7z_archive(file_path)
        technical_sections.append(z7_data)
        child_artifacts.extend(z7_files)
    else:
        art_data, art_iocs, art_mal = analyze_single_artifact(file_path, depth=0)
        technical_sections.append(art_data)
        network_iocs.extend(art_iocs)
        if art_mal:
            is_gti_malicious = True

    # EML添付ファイルやZIP/CAB中身を自動連鎖解析
    for child in child_artifacts[:6]:
        print(f"\n[*] [自動連鎖] 抽出されたファイル ({child.name}) を解析中...")
        c_data, c_iocs, c_mal = analyze_single_artifact(child, depth=1)
        technical_sections.append(f"=== 添付/内包ファイル解析結果 ({child.name}) ===\n{c_data[:2500]}")
        network_iocs.extend(c_iocs)
        if c_mal:
            is_gti_malicious = True

    # 抽出されたネットワークIoCをGTIに追加照会
    unique_iocs = list(set(network_iocs))[:5]
    if unique_iocs and GTI_API_KEY:
        print(tr(f"[*] [Phase 3] 抽出された通信先候補 ({len(unique_iocs)} 件) を GTI に追加照会中...", f"[*] [Phase 3] Querying {len(unique_iocs)} extracted network indicator(s) on GTI..."))
        ioc_res = [query_gti_ioc(val, typ) for typ, val in unique_iocs]
        ioc_res = [r for r in ioc_res if r]
        if ioc_res:
            technical_sections.append("【抽出された通信先(IoC)のGTI評価】\n" + "\n".join(ioc_res))

    combined_tech_data = "\n\n".join(technical_sections)
    # チャンク分割解析やILSpy/Ghidra詳細解析が含まれる場合は、要約を切らないよう上限枠を拡張する
    is_deep_analyzed = (("【チャンク分割連続解析サマリー】" in combined_tech_data or "[Chunked Sequential Analysis Summary]" in combined_tech_data)) or ("自動逆コンパイル＆AIコード解析結果" in combined_tech_data)
    MAX_AI_CHARS = 6500 if is_deep_analyzed else 4200
    total_chars = len(combined_tech_data)
    sent_chars = min(total_chars, MAX_AI_CHARS)
    coverage_pct = (sent_chars / total_chars * 100) if total_chars > 0 else 100.0

    if total_chars <= MAX_AI_CHARS:
        coverage_note = tr(f"> 📊 **AI解析カバー率:** **100.0%**（抽出データ全 `{total_chars:,}` 文字をすべてAIへ送信済み／切り捨てなし）", f"> 📊 **AI Analysis Coverage:** **100.0%** (All `{total_chars:,}` extracted characters sent to AI / No truncation)")
    else:
        dropped_chars = total_chars - sent_chars
        coverage_note = (
            f"> ⚠️ **AI解析カバー率:** **{coverage_pct:.1f}%**（全 `{total_chars:,}` 文字中 先頭 `{sent_chars:,}` 文字のみ解析 ／ **残り {100.0 - coverage_pct:.1f}% [`{dropped_chars:,}` 文字] が未解析**）\n"
            f"> ※ 切り捨てられた後半に重要処理が含まれる可能性があるため、必要に応じて分割解析または生ログ確認を行ってください。"
        )
    print(tr(f"[*] AI解析カバー率: {coverage_pct:.1f}% ({sent_chars:,} / {total_chars:,} 文字)", f"[*] AI Analysis Coverage: {coverage_pct:.1f}% ({sent_chars:,} / {total_chars:,} chars)"))

    has_clean_gti = ("検知エンジン数: 0 (悪性)" in gti_summary or "Detection Engines: 0 (Malicious)" in gti_summary) or ("検知エンジン数: 0 (悪性)" in combined_tech_data)
    has_dangerous_script_or_macro = any(k in combined_tech_data for k in ["【重要警告】", "【自動XOR復号成功】", "Suspicious", "autoexec", "AutoOpen"])
    is_gti_clean = has_clean_gti and (not is_gti_malicious) and (not has_dangerous_script_or_macro)

    override_instruction = ""
    if is_gti_malicious:
        override_instruction = (
            "- 【重要：悪性確定】GTI脅威インテリジェンスにより既に「悪性（Malicious / 脅威アクター関連）」と確定しています。"
            "たとえローカル解析で暗号化・難読化されて中身が見えなくても、**絶対に「安全」「低」とは判定せず、必ず「総合危険度：高」**とし、攻撃手口を解説してください。\n"
        )
    elif is_gti_clean:
        override_instruction = (
            "- 【重要：誤検知防止ブレーキ】GTIの70以上のセキュリティエンジンで「悪性検知 0件」であり、かつ明確なC2通信先や悪意あるコマンドも抽出されていません。"
            "Capaが検知したATT&CK機能（システム情報取得やデータ処理など）は、正規のソフトウェアやオープンソースの共有ライブラリ（.so / .dll）でも標準的に使われる機能です。"
            "そのため、**必ず「総合危険度：低（または安全）」とし、「正規のプログラム・共有ライブラリの可能性が高い（誤検知の可能性大）」と結論づけてください。**「高度なマルウェア」と断定してはいけません。\n"
        )

    prompt = f"""
あなたは経験豊富なシニアセキュリティアナリストです。防御およびインシデント対応の目的で、以下の「GTI脅威インテリジェンス情報」と「ローカル自動解析結果（メール/ZIP展開・静的/動的解析）」を統合・客観分析し、専門知識がない担当者でもすぐに行動を判断できるよう日本語で総合トリアージレポートを作成してください。

【重要ルール】
{override_instruction}- **客観的事実の明記：** GTIの悪性検知数が「0」の場合は、必ずレポート内で「**GTIのセキュリティエンジン（全75エンジン等）では『Undetected（未検出／悪性検知0件）』と判定されている**」という客観的事実を明確に記載してください。「未登録」や「悪性」と混同しないでください。
- **ローカル解析の積極活用：** GTIの引用だけでなく、ローカル解析ツール（olevba / capa / floss / box-js / Lua・バッチ解析など）が抽出した具体的な機能タグ・文字列・構造を必ず読み解き、攻撃の仕組みを分かりやすく解説してください。
- **事実と推測の分離・捏造禁止：** 入力データに記載されていないMD5やSHA1などのハッシュ値は絶対に作成（捏造）しないでください。
- **トラッカー・関連履歴の評価：** 抽出されたURLやドメインのGTI評価に「trackers（トラッカー）」カテゴリや「関連コレクション/観測履歴（Associations）」が含まれている場合は、マルウェア検知が0件であっても「無害・安全」とはせず、**「Suspicious（不審・開封確認ビーコンや偵察として悪用されるリスクあり）」**と評価してください。
- 冗長な前置きや挨拶は省き、すぐ本題から書き始めてください。
- 全体で1500〜2000文字程度に収め、必ず最後の項目まで完結させてください。
- **PDF・Officeの過剰評価の防止：** PDFの `/OpenAction`（ページ表示設定等）や `/URI`（`mailto:` や一般的なWebリンク）のみで直ちに「高危険度マルウェア」と断定しないでください。JavaScript（`/JS`）・外部コマンド起動（`/Launch`）・悪性マクロ・不審なEXE/スクリプトのドロップ、またはGTIでの明確な悪性検知（Malicious）がない場合、単なるビジネス案内・スパム・広告メールの可能性を優先的に検討し、総合危険度は「低」または「安全」と評価してください。
- **GTIサンドボックス通信の注意：** GTIの観測通信先に `adobe.net`、`microsoft.com`、`amazonaws.com` などの正規クラウド・ソフト更新通信が含まれる場合、それらは「GTIの解析環境でビューアソフト（Acrobat等）が動作した際の正規通信」である可能性が高いため、C2サーバーと断定しないでください。
- **添付ファイル側のGTI結果の優先：** 親ファイル（.emlや.zip）が「GTI未登録」であっても、添付ファイルやドロップファイル側にGTIの検知結果（例：Undetected 0/75）がある場合は、そちらの客観的事実を優先して評価してください。
- **根拠の引用強制（ハルシネーション防止）：** 挙動を解説する際は、必ず入力データ（GTI・Capa・FLOSS・Ghidra等）に実在するAPI名・関数名・文字列・URLを ``（バッククォート）で囲んで引用し、元データにないAPIやURLを推測で補完しないでください。

【出力フォーマット】
### 1. 総合危険度と客観的事実
- **AI総合危険度判定:** （高 / 中 / 低 / 安全 のいずれかをAI自身の分析で判定）
- **GTIエンジン判定事実:** （例：GTI登録済み・Undetected（悪性検知 0 / 全75エンジン）、または GTIデータベース未登録 等を正確に転記）
- **検体分類:** {cat_desc}
- **推定されるマルウェア・攻撃の正体:** （GTIの検知事実とローカル解析結果を総合した結論を3行以内で要約）

### 2. 技術的挙動と攻撃メカニズム分析（ローカル解析 × GTI統合）
（メールヘッダ・本文誘導・ZIP/CAB内包物・マクロ/バイナリ/Luaの検出機能タグ・難読化・C2通信・GTI脅威ファミリー情報などを組み合わせ、侵入から活動までの流れを箇条書きで分かりやすく解説）

### 3. 両面からの技術的評価（悪性の可能性 vs 正規・誤検知の可能性）
- **【悪性・脅威とみなす根拠】**
  （解析ツールが検出した危険な機能タグ、拡張子偽装、XOR暗号化、不審な通信先、GTIの悪性判定などから脅威と判断する根拠）
- **【正規プログラム・誤検知とみなす根拠】**
  （メール認証の通過、GTIでのUndetected判定、正規インフラ通信や共有ライブラリの特徴など、正規・誤検知と考えられる根拠）

### 4. 抽出されたIoC（侵害指標）一覧
（入力データに実際に記載されているSHA256、ファイル名、送信元アドレス、誘導URL、C2通信先ドメイン/IPを漏れなく列挙。存在しないハッシュは書かないこと。なお、MicrosoftやLet's Encrypt等の正規インフラ通信が含まれる場合は末尾に「参考：正規インフラ通信」として分けて記載すること）

### 5. 現場担当者が取るべき初動対応
（上記2つの可能性と専門知識がない担当者の運用を踏まえ、隔離・ブロック・メール回収・エスカレーション手順を番号付きで提示）

### 6. 抽出・復号された内包ファイル一覧（個別再解析用）
（アーカイブ展開やXOR復号によって `extracted_drops` フォルダに保存されたファイルがある場合、ファイル名・保存先フルパスを列挙し、「詳細解析（Ghidra逆コンパイルやスクリプト単体解析）を行うにはこれらのファイルを個別に解析batへ投入してください」と明記すること。抽出ファイルがない場合は「なし」と記載）

=== 検体基本情報 ===
ファイル名: {file_path.name}
SHA256: {file_hash}

=== GTI 脅威インテリジェンス ===
{gti_summary}

=== ローカル自動解析・展開データ ===
{combined_tech_data[:MAX_AI_CHARS]}
"""

    print(tr(f"\n[*] ローカルAI ({MODEL_NAME}) で最終統合レポートを生成中...\n", f"\n[*] Generating final integrated report with local AI ({MODEL_NAME})...\n"))
    print("=" * 65)
    print(tr("【統合マルウェア解析レポート】", "[Integrated Malware Analysis Report]"))
    print("=" * 65 + "\n")

    report_chunks = []
    if LANG_MODE == "en":
        en_ov = ""
        if is_gti_malicious:
            en_ov = "- [CRITICAL: CONFIRMED MALICIOUS] GTI Threat Intelligence confirms this file is malicious. Rate Overall Risk as HIGH and explain the attack mechanism.\n"
        elif is_gti_clean:
            en_ov = "- [CRITICAL: FALSE POSITIVE BRAKE] GTI shows 0 detections across 70+ engines with no clear C2. Rate Overall Risk as LOW or SAFE (likely legitimate software).\n"
        prompt = (
            "You are a senior security analyst. Write a comprehensive malware triage report strictly in English based on the GTI Threat Intelligence and Local Analysis data below.\n\n"
            "[STRICT RULES]\n"
            f"{en_ov}"
            "- State objective GTI detection facts accurately (do not confuse Undetected 0/75 with Unregistered).\n"
            "- Analyze specific tags, strings, and behaviors from local tools (olevba, capa, floss, box-js, Ghidra, etc.).\n"
            "- Separate facts from inference. Never fabricate MD5/SHA1 hashes not present in the input.\n"
            "- Quote actual API names, strings, URLs, and IPs from the input using backticks.\n"
            "- Omit greetings and write 1500-2000 characters in English.\n\n"
            "[OUTPUT FORMAT]\n"
            "### 1. Overall Risk & Objective Facts\n"
            "- **AI Overall Risk Assessment:** (High / Medium / Low / Safe)\n"
            "- **GTI Engine Fact:** (Exact GTI status)\n"
            f"- **Sample Classification:** {cat_desc}\n"
            "- **Suspected Threat Identity:** (3-line summary)\n\n"
            "### 2. Technical Behavior & Attack Mechanism\n"
            "(Bullet points combining local analysis tags, obfuscation, C2 communication, and GTI associations)\n\n"
            "### 3. Dual-Perspective Evaluation (Malicious vs. Benign/False Positive)\n"
            "- **Indicators of Threat:**\n"
            "- **Indicators of Legitimate Software / False Positive:**\n\n"
            "### 4. Extracted IoCs (Indicators of Compromise)\n"
            "(List all actual SHA256, filenames, sender emails, URLs, domains, and IPs from the input. Separate legitimate cloud infrastructure at the bottom.)\n\n"
            "### 5. Recommended Initial Incident Response\n"
            "(Numbered actionable steps for containment, blocking, and escalation)\n\n"
            "### 6. Extracted / Decrypted Dropped Files\n"
            "(List files in `extracted_drops` with full paths, or state 'None'.)\n\n"
            f"=== Sample Info ===\nFilename: {file_path.name}\nSHA256: {file_hash}\n\n"
            f"=== GTI Threat Intelligence ===\n{gti_summary}\n\n"
            f"=== Local Analysis Data ===\n{combined_tech_data[:MAX_AI_CHARS]}\n"
        )

    chat_history = [{'role': 'user', 'content': prompt}]

    try:
        stream = ollama.chat(
            model=MODEL_NAME,
            messages=chat_history,
            stream=True,
            think=False,
            options={
                'temperature': 0.1,
                'num_ctx': 12288,
                'num_predict': -1
            }
        )
        print(tr("[*] AI 思考中", "[*] AI Thinking"), end="", flush=True)
        thinking_shown = False
        thinking_count = 0
        for chunk in stream:
            msg = chunk.get('message', {})
            if msg.get('thinking') and not thinking_shown:
                thinking_count += 1
                if thinking_count % 10 == 0:
                    print(".", end="", flush=True)

            piece = msg.get('content', '')
            if piece:
                if not thinking_shown:
                    print("\n")
                    thinking_shown = True
                print(piece, end='', flush=True)
                report_chunks.append(piece)

        full_report_text = "".join(report_chunks)
        print("\n" + "=" * 65)
        raw_evidence = f"{file_path.name}\n{file_hash}\n{gti_summary}\n{combined_tech_data}"
        verified_report = verify_report_grounding(full_report_text, raw_evidence)
        save_reports(file_path, file_hash, gti_summary, verified_report, coverage_note)
        print(tr("[*] 全パイプライン処理完了", "[*] Full Pipeline Processing Complete"))

        # 会話履歴にAIの初期レポートを追加して「更問いモード」へ移行
        chat_history.append({'role': 'assistant', 'content': full_report_text})

        print("\n" + "=" * 65)
        print(tr("[*] 追加質問（更問い）モード: 解析結果について続けて質問できます。", "[*] Follow-up Q&A Mode: You can ask further questions about the analysis results."))
        print(tr("[*] 終了する場合は何も入力せず Enter（または exit）を押してください。", "[*] Press Enter with empty input (or type exit) to quit."))
        print("=" * 65)

        while True:
            try:
                user_q = input(tr("\n質問 > ", "\nQuestion > ")).strip()
            except (EOFError, KeyboardInterrupt):
                break
            if not user_q or user_q.lower() in ("exit", "quit", "q", "終了"):
                print(tr("[*] 対話モードを終了します。", "[*] Exiting interactive mode."))
                break

            chat_history.append({'role': 'user', 'content': user_q})
            print(tr("\n回答 > ", "\nAnswer > "), end="", flush=True)

            ans_chunks = []
            q_stream = ollama.chat(
                model=MODEL_NAME,
                messages=chat_history,
                stream=True,
            think=False,
                options={
                    'temperature': 0.2,
                    'num_ctx': 12288,
                    'num_predict': -1
                }
            )
            q_thinking_shown = False
            q_thinking_count = 0
            for chunk in q_stream:
                msg = chunk.get('message', {})
                if msg.get('thinking') and not q_thinking_shown:
                    q_thinking_count += 1
                    if q_thinking_count % 10 == 0:
                        print(".", end="", flush=True)
                piece = msg.get('content', '')
                if piece:
                    if not q_thinking_shown:
                        print("\n")
                        q_thinking_shown = True
                    print(piece, end='', flush=True)
                    ans_chunks.append(piece)

            print("\n" + "-" * 65)
            chat_history.append({'role': 'assistant', 'content': "".join(ans_chunks)})

    except Exception as e:
        print(tr(f"\n[エラー] Ollama との通信に失敗しました: {e}", f"\n[ERROR] Failed to communicate with Ollama: {e}"))

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python triai.py <target_file> [--lang en|ja]")
        sys.exit(1)

    for raw_arg in sys.argv[1:]:
        cleaned_arg = raw_arg.strip().strip('"').strip("'")
        target = Path(cleaned_arg)
        if not target.exists():
            print(tr(f"[ERROR] ファイルが見つかりません: {target}", f"[ERROR] File not found: {target}"))
            continue
        run_full_pipeline(target)

