"""FORTIFY_SOURCE が何を止めるか（Lv22）。x64 の Lv22 と対。

`hello_aarch64_fmt_fortify` は `hello_aarch64_fmt` と同じソースを `-O1 -D_FORTIFY_SOURCE=2`
でビルドしたもの（それ以外の緩和策は同じ: full RELRO / canary / NX / PIE）。
FORTIFY は **-O1 以上でしか効かない**（-O0 では `printf` が `_chk` 系に置き換わらない）。

実測した 3 つの顔（glibc の `__printf_chk` の挙動。x64 と同じ）:
  1. 素の `%p` 連打（位置指定なし）は **そのまま通る** —— 40 番目が canary
  2. 位置指定 `%41$p` は `*** invalid %N$ use detected ***` で **abort**
  3. `%hn` の書き込みは `*** %n in writable segments detected ***` で **abort**

素の `%p` 連打では 40 番目が canary。Lv5 の `%41$p` と 1 つずれるが、それは
「位置指定が書式自身を数に入れる」からではない（同一プロセスで実測: `%41$p` ==
41 番目の `%p`）。ずれるのはビルド差で、こちらは -O1 なのでフレームが 1 スロット
動く（-O0 の `hello_aarch64_fmt` は 41 番目、-O1 の FORTIFY 版は 40 番目）。
"""
from .common import *

from . import marker as stage_marker

BIN = "hello_aarch64_fmt_fortify"
CANARY_ARG = 40                      # 素の %p 連打では 40 番目（位置指定は %41$p）
POS_SPEC = b"%41$p"                  # Lv5 で使っている位置指定
ABORT_NDOLLAR = b"*** invalid %N$ use detected ***"
ABORT_N = b"*** %n in writable segments detected ***"


def attempt(spec):
    """1行送って、（終了コード, 出力）を返す。EOF を送って題材のループを抜ける。"""
    io = process(binary(BIN))
    try:
        io.sendline(spec)
        io.shutdown("send")
        out = io.recvall(timeout=5)
        rc = io.poll(block=True)
        return rc, out
    finally:
        io.close()


def run() -> bool:
    ok_all = True

    # 1) 素の %p 連打は通る: 40 番目（canary の場所）が「0x…00」で終わる
    rc, out = attempt(b"%p." * (CANARY_ARG - 1) + b"%p")
    toks = out.strip().split(b".")
    canary = toks[CANARY_ARG - 1] if len(toks) >= CANARY_ARG else b""
    # rc が None は「recvall のタイムアウトでプロセスが終わっていない」＝ 判定できない。
    # 以前は (0, None) を通していたので、ハングしても「通る」と書いていた。
    ok = rc == 0 and canary.startswith(b"0x") and canary.endswith(b"00")
    log.info(f"1) 素の %p 連打: rc={rc} canary={canary!r} → {'通る' if ok else '落ちた'}")
    if ok:
        print("FORTIFY_LEAK_PLAIN_OK")
    ok_all = ok_all and ok

    # 2) 位置指定 %41$p は abort（invalid %N$ use）
    rc, out = attempt(POS_SPEC)
    ok = rc == -6 and ABORT_NDOLLAR in out
    log.info(f"2) 位置指定 {POS_SPEC!r}: rc={rc} → {'止まった' if ok else '通ってしまった'}")
    if ok:
        print("FORTIFY_NDOLLAR_BLOCKED")
    ok_all = ok_all and ok

    # 3) %hn の書き込みは abort（%n in writable segments）
    rc, out = attempt(b"%65c%hn")
    ok = rc == -6 and ABORT_N in out
    log.info(f"3) %hn の書き込み: rc={rc} → {'止まった' if ok else '通ってしまった'}")
    if ok:
        print(stage_marker(22))
    ok_all = ok_all and ok

    return ok_all
