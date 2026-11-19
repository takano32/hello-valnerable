# -*- coding: utf-8 -*-
"""番外: 溢れる先がグローバル（.bss）だとカナリアが働かない（x64）。aarch64 の Lv9 と対。

題材 `hello_global` は `char buf[256]` が .bss にあるので、カナリア（スタック上の配列しか
守らない）は main にすら入らない。300 バイトでも 4096 バイトでも落ちずに全部 echo する。

**実測**: `hello_global` は 300 バイト → exit 0、4096 バイト → exit 0（どちらも全文を echo）。
対照の `hello`（スタック + カナリア）は同じ 300 バイトで `*** stack smashing detected ***`。
「落ちないから安全」ではなく、溢れた先（隣の .bss/.data）を壊しているだけ。
"""
from .common import *

from . import marker as stage_marker

MARKER = stage_marker(9).encode()


def run() -> bool:
    ok = True

    for size in (300, 4096):
        # ASLR は切る。この題材は PIE なので、ASLR 有効だと .bss の位置が変わり、
        # 4096 バイトの溢れが未マップ域に届いて SIGSEGV になる（x86_64 ネイティブの CI で実測）。
        # 主張は「.bss だからカナリアが付かない」であって、ASLR 耐性ではない。
        out, rc = send_and_collect(
            spawn("hello_global"), b"A" * size, timeout=8.0, decode=False, block=False
        )
        echoed = out.count(b"A")
        log.info(f"{size} バイト → exit {rc}、echo された A は {echoed} 個")
        # 端数は scanf の読み方（最後の空白まで）で 1〜2 文字ずれるので許容する。
        # 大事なのは「256 をはるかに超えて書き、それでも落ちない」こと。
        ok &= rc == 0 and echoed >= size - 2

    out, rc = send_and_collect(
        spawn("hello"), b"A" * 300, timeout=8.0, decode=False, block=False
    )
    aborted = rc == -6 and b"stack smashing" in out
    log.info(f"対照 hello（スタック + カナリア）300 バイト → exit {rc}、stack smashing={aborted}")
    ok &= aborted

    if not ok:
        log.failure("グローバルの溢れの扱いが期待と違う")
        return False
    print(MARKER.decode())
    return True
