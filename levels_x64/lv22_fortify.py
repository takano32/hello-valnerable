"""FORTIFY_SOURCE が何を止めるか（Lv22）。aarch64 の Lv22 と対。

`hello_fmt_fortify` は `hello_fmt` と同じソースを `-O1 -D_FORTIFY_SOURCE=2` で
ビルドしたもの（それ以外の緩和策は同じ: full RELRO / canary / NX / PIE）。
FORTIFY は **-O1 以上でしか効かない**（-O0 では `printf` が `_chk` 系に置き換わらない）
ので、この題材だけ `-O1` でビルドしてある。

実測した 3 つの顔（glibc の `__printf_chk` の挙動）:
  1. 素の `%p` 連打（位置指定なし）は **そのまま通る** —— canary まで取れる
  2. 位置指定 `%39$p` は `*** invalid %N$ use detected ***` で **abort**
  3. `%hn` の書き込みは `*** %n in writable segments detected ***` で **abort**

つまり FORTIFY は「書き込み」だけでなく「位置指定による短いリーク」も止めて、
素の `%p` 連打だけが残る。README が「位置指定の方が早い」と書いている場面は、
FORTIFY が無効のときの話になる。
"""
from .common import *

from . import marker as stage_marker

BIN = "hello_fmt_fortify"
# 素の %p 連打では 38 番目が canary。Lv5 の %39$p と 1 つずれるが、それは
# 「位置指定が書式自身を数に入れる」からではない（実測で %39$p == 39 番目の %p）。
# ずれるのはビルド差で、こちらは -O1 なのでフレームが 1 スロット動く
# （-O0 の hello_fmt は 39 番目、-O1 の hello_fmt_fortify は 38 番目）。
CANARY_ARG = 38
ABORT_NDOLLAR = b"*** invalid %N$ use detected ***"
ABORT_N = b"*** %n in writable segments detected ***"


def attempt(spec):
    """1行送って、（終了コード, 出力）を返す。EOF を送って題材のループを抜ける。"""
    io = spawn(BIN, no_aslr=False)
    try:
        io.sendline(spec)
        io.shutdown("send")
        out = io.recvall(timeout=5)
        rc = io.poll(block=True)
        return rc, out
    finally:
        io.close()


def main() -> int:
    ok_all = True

    # 1) 素の %p 連打は通る: 38 番目（canary の場所）が「0x…00」で終わる
    rc, out = attempt(b"%p." * (CANARY_ARG - 1) + b"%p")
    toks = out.strip().split(b".")
    canary = toks[CANARY_ARG - 1] if len(toks) >= CANARY_ARG else b""
    ok = rc == 0 and canary.startswith(b"0x") and canary.endswith(b"00")
    print(f"1) 素の %p 連打: rc={rc} canary={canary!r} → {'通る' if ok else '落ちた'}")
    if ok:
        print("FORTIFY_LEAK_PLAIN_OK")
    ok_all = ok_all and ok

    # 2) 位置指定 %39$p は abort（invalid %N$ use）
    rc, out = attempt(b"%39$p")
    ok = rc == -6 and ABORT_NDOLLAR in out
    print(f"2) 位置指定 %39$p: rc={rc} → {'止まった' if ok else '通ってしまった'}")
    if ok:
        print("FORTIFY_NDOLLAR_BLOCKED")
    ok_all = ok_all and ok

    # 3) %hn の書き込みは abort（%n in writable segments）
    rc, out = attempt(b"%65c%hn")
    ok = rc == -6 and ABORT_N in out
    print(f"3) %hn の書き込み: rc={rc} → {'止まった' if ok else '通ってしまった'}")
    if ok:
        print(stage_marker(22))
    ok_all = ok_all and ok

    return 0 if ok_all else 1


def run() -> bool:
    """段階を実行して成否だけを返す（CLI が RESULT 行を出す）。"""
    return main() == 0
