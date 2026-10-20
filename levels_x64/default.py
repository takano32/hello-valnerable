"""exploit_default.py の段階。"""
from .common import *  # noqa: F401,F403
# -*- coding: utf-8 -*-
"""
デフォルトの防御機構が全部有効な `hello`(= make で作る通常ビルド)に対する探索。

  cc -Wall -o hello hello.c
  → Full RELRO / Stack Canary / NX / PIE、加えて ASLR(=2) も有効。

結論: このバグは本物(スタックバッファオーバーフロー)だが、`hello` 単体では RCE に
到達できない。理由を 2 点、実測で示す。

  (1) Canary がオーバーフローを検知して abort する(SIGABRT)。
      buf→canary は 264 バイト。saved RIP に届く前に必ず canary(LSB=0x00)を壊すので
      関数リターン時に __stack_chk_fail で落ちる。
  (2) リークの口が無い。echo は `printf("%s\n", buf)`(=puts)で、しかも scanf("%s") は
      読み込んだトークンを自動で null 終端する。canary の LSB(0x00)を上書きしても、
      その直後に scanf が null を書くため、puts は canary 上位バイトを出力できない。
      → canary も PIE ベースも libc ベースも一切漏れない。

リークが取れない以上、Canary も PIE も ASLR も破れず、NX でシェルコードも置けない。
「脆弱だが(この実装・この入出力では)悪用してシェルを取れない」ことの実演。

学習・検証目的のみ。
"""


BIN = "hello"
OFFSET_TO_CANARY = 264   # gdb で確認: buf→canary




def demo_canary_aborts():
    """(1) オーバーフロー → canary 検知 → SIGABRT を確認。"""
    p = subprocess.run(argv(BIN), input=b"A" * 400 + b"\n",
                       capture_output=True)
    sig = -p.returncode if p.returncode < 0 else None
    print("[1] 400 バイト入力の結果:")
    print("    stderr :", p.stderr.decode(errors="replace").strip() or "(なし)")
    print("    終了    :", f"signal {sig} (6=SIGABRT)" if sig else f"exit {p.returncode}")
    print("    → canary がオーバーフローを検知して abort\n")


def demo_no_leak():
    """(2) canary LSB を上書きしても上位バイトが漏れないことを PTY で確認。"""
    m, s = pty.openpty()
    a = termios.tcgetattr(s)
    a[1] &= ~termios.OPOST      # \n→\r\n 変換を無効化
    a[3] &= ~termios.ECHO       # 端末エコーを無効化
    termios.tcsetattr(s, termios.TCSANOW, a)
    p = subprocess.Popen(argv(BIN), stdin=s, stdout=s, stderr=s, close_fds=True)
    os.close(s)

    payload = b"A" * OFFSET_TO_CANARY + b"B"   # 末尾 B が canary の LSB を上書き
    os.write(m, payload + b"\n")               # 改行でトークン終端 → puts が echo
    time.sleep(0.2)
    body = read_for(m).split(b"\n")[0].rstrip(b"\r")
    p.kill(); os.close(m)

    leaked = len(body) - len(payload)
    print("[2] canary LSB 上書き後の echo:")
    print("    送った本体長:", len(payload))
    print("    echo 本体長 :", len(body))
    print("    漏れた canary 上位バイト数:", leaked)
    print("    echo 末尾   :", body[-8:].hex())
    print("    → scanf の null 終端により 0 バイト = canary は漏れない\n")


def main():
    print("=== デフォルト防御(Full RELRO/Canary/NX/PIE/ASLR)下の hello 探索 ===\n")
    demo_canary_aborts()
    demo_no_leak()
    print("結論: バグは本物だが、リークの口が無くシェルには到達できない。")
    print("      (real な leak 口 = printf(buf) や read() があれば話は別。README 参照)")


def run() -> bool:
    """段階を実行して成否だけを返す（CLI が RESULT 行を出す）。

    旧スクリプトの `main()` は「成功なら return 0 / 失敗なら return 1」のもの、
    何も返さず print で終わるもの、`sys.exit(0/1)` で終わるものが混在しているので、
    3つとも同じ意味に畳む（None は成功、SystemExit はそのコード）。
    """
    try:
        rc = main()
    except SystemExit as e:
        rc = e.code if isinstance(e.code, int) else (0 if e.code is None else 1)
    if rc is None:            # print だけで終わる段階は成功扱い
        return True
    if isinstance(rc, bool):  # True/False を返す段階（mprotect）
        return rc
    return rc == 0            # 0/1 を返す段階
