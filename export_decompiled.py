# -*- coding: utf-8 -*-
import os
import sys
from ghidra.app.decompiler import DecompInterface
from ghidra.util.task import ConsoleTaskMonitor

# マルウェア解析で注目すべき危険APIキーワード
#SUSPICIOUS_APIS = [
#    "VirtualAlloc", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection",
#    "OpenProcess", "ShellExecute", "CreateProcess", "WinExec", "URLDownloadToFile",
#    "InternetOpen", "InternetConnect", "HttpSendRequest", "WSAStartup", "connect",
#    "RegSetValue", "RegCreateKey", "CryptEncrypt", "CryptDecrypt", "IsDebuggerPresent",
#    "GetProcAddress", "LoadLibrary", "SetWindowsHookEx", "GetAsyncKeyState"
#]
# マルウェア固有の危険API（標準ランタイム関数で誤爆しやすい GetProcAddress/LoadLibrary を除外）
HIGH_RISK_APIS = [
    "VirtualAlloc", "VirtualProtect", "WriteProcessMemory", "CreateRemoteThread",
    "NtUnmapViewOfSection", "OpenProcess", "ShellExecute", "CreateProcess", "WinExec",
    "URLDownloadToFile", "InternetOpen", "InternetConnect", "HttpSendRequest",
    "WSAStartup", "connect", "send", "recv", "RegSetValue", "RegCreateKey",
    "CryptEncrypt", "CryptDecrypt", "BCryptDecrypt", "IsDebuggerPresent",
    "SetWindowsHookEx", "GetAsyncKeyState", "CreateService", "AdjustTokenPrivileges"
]

def run():
    # Ghidra 12.2 (PyGhidra) と従来環境の両方で引数・プログラムオブジェクトを取得
    try:
        args = getScriptArgs()
        prog = currentProgram
    except NameError:
        import pyghidra
        args = sys.argv[1:]
        prog = pyghidra.current_program()

    if not args:
        print("[ERROR] 出力先ファイルパスが指定されていません。")
        return

    out_path = args[0]
    decomp = DecompInterface()
    decomp.openProgram(prog)
    monitor = ConsoleTaskMonitor()

    fm = prog.getFunctionManager()
    funcs = list(fm.getFunctions(True))

    target_funcs = []
    for f in funcs:
        fname = f.getName()
        if fname in ("entry", "main", "WinMain", "DllMain") or fname.startswith("FUN_"):
            res = decomp.decompileFunction(f, 30, monitor)
            if res and res.decompileCompleted():
                c_code = res.getDecompiledFunction().getC()
                #score = sum(1 for api in SUSPICIOUS_APIS if api in c_code)
                score = sum(1 for api in HIGH_RISK_APIS if api in c_code)
                if fname in ("entry", "main", "WinMain", "DllMain"):
                    score += 5
                if score > 0:
                    target_funcs.append((score, fname, f.getEntryPoint().toString(), c_code))

    target_funcs.sort(key=lambda x: x[0], reverse=True)

    with open(out_path, "w", encoding="utf-8") as fp:
        fp.write("=== Ghidra 自動逆コンパイル抽出結果 (重要関数上位) ===\n")
        fp.write("プログラム名: %s / 総関数数: %d / 抽出関数数: %d\n\n" % (
            prog.getName(), len(funcs), min(len(target_funcs), 12)
        ))

        for score, fname, addr, c_code in target_funcs[:12]:
            fp.write("--------------------------------------------------\n")
            fp.write("関数名: %s (アドレス: %s / 重要度スコア: %d)\n" % (fname, addr, score))
            fp.write("--------------------------------------------------\n")
            fp.write(c_code[:1800] + "\n\n")

    decomp.dispose()
    print("[SUCCESS] 逆コンパイル結果を出力しました: " + out_path)

if __name__ == "__main__":
    run()
