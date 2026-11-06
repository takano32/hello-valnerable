# -*- coding: utf-8 -*-
"""番外: `scanf("%255s")` の正しい書き方では溢れない（x64）。aarch64 の Lv8 と対。

題材 `hello_safe` は幅指定つきなので、300 バイト流しても **1 回の読み取りは 255 文字まで**。
残りは次の `scanf` が読むので、出力は複数行に割れる（合計は入力と同じ長さ）。

**実測**: 300 バイト → 255 + 45 の 2 行。4096 バイト → 17 行、最長 255 文字、exit 0。
対照として同じ 300 バイトを `hello`（幅指定なし）に流すと `*** stack smashing detected ***` で abort。
"""
from .common import *  # noqa: F401,F403

from . import marker as stage_marker

MARKER = stage_marker(8).encode()


def _lines(out: bytes):
    return [ln for ln in out.split(b"\n") if ln]


def run() -> bool:
    ok = True

    for size in (300, 4096):
        io = spawn("hello_safe", no_aslr=False)
        io.sendline(b"A" * size)
        io.shutdown("send")
        out = io.recvall(timeout=8)
        rc = io.poll()
        io.close()
        ls = _lines(out)
        longest = max((len(x) for x in ls), default=0)
        log.info(f"{size} バイト → {len(ls)} 行 / 最長 {longest} 文字 / exit {rc}")
        ok &= rc == 0 and longest <= 255 and sum(len(x) for x in ls) == size

    # 対照: 幅指定が無ければ同じ入力でカナリアが落ちる
    io = spawn("hello", no_aslr=False)
    io.sendline(b"A" * 300)
    io.shutdown("send")
    out = io.recvall(timeout=8)
    rc = io.poll()
    io.close()
    aborted = rc == -6 and b"stack smashing" in out
    log.info(f"対照 hello（幅指定なし）300 バイト → exit {rc}、stack smashing={aborted}")
    ok &= aborted

    if not ok:
        log.failure("幅指定の効き方が期待と違う")
        return False
    print(MARKER.decode())
    return True
