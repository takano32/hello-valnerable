"""番外: 溢れる先がグローバル変数だと落ちない（Lv9）。

題材 `hello_armhf_global` は `char gbuf[256]` が .bss にあるので、`scanf("%s")` で
どれだけ溢れてもカナリアにも保存レジスタにも届かない。aarch64 の Lv9 と同じ観察。

**実測**: 300 バイトでも 4096 バイトでも `len=300` / `len=4096` を出して exit 0
（クラッシュしない）。「溢れているのに落ちない」ので、溢れ＝即乗っ取りではないこと、
そして「落ちないから安全」でもないこと（隣のグローバルを壊せる）を示す段階。
"""
from .common import *

from . import marker as stage_marker

MARKER = stage_marker(9).encode()


def run() -> bool:
    results = []
    for size in (300, 4096):
        out, rc = send_and_collect(
            spawn("hello_armhf_global"), b"A" * size, timeout=8.0, decode=False, block=False
        )
        ok = rc == 0 and f"len={size}".encode() in out
        log.info(f"{size} バイト → len={size} / exit {rc}（クラッシュしない: {ok}）")
        results.append(ok)

    if not all(results):
        log.failure("グローバル変数の溢れで落ちてしまった（.bss の後ろを壊している）")
        return False

    # 陰性対照: スタック配列＋canary の `hello_armhf_prot` に同じ 300 バイトを流すと SIGABRT (-6) になる（T353）。
    ctrl_out, ctrl_rc = send_and_collect(spawn("hello_armhf_prot"), b"A" * 300, timeout=8, decode=False, block=True)
    aborted = ctrl_rc == -6 and b"stack smashing" in ctrl_out
    log.info(f"対照 hello_armhf_prot（スタック+canary）300 バイト → rc={ctrl_rc} stack smashing={aborted}")
    if not aborted:
        log.failure(f"対照の hello_armhf_prot が canary abort しなかった（rc={ctrl_rc}）")
        return False

    print(MARKER.decode())
    return True
