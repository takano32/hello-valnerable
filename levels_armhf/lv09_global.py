"""番外: 溢れる先がグローバル変数だと落ちない（Lv9）。

題材 `hello_armhf_global` は `char gbuf[256]` が .bss にあるので、`scanf("%s")` で
どれだけ溢れてもカナリアにも保存レジスタにも届かない。aarch64 の Lv9 と同じ観察。

**実測**: 300 バイトでも 4096 バイトでも `len=300` / `len=4096` を出して exit 0
（クラッシュしない）。「溢れているのに落ちない」ので、溢れ＝即乗っ取りではないこと、
そして「落ちないから安全」でもないこと（隣のグローバルを壊せる）を示す段階。
"""
from .common import *  # noqa: F401,F403

from . import marker as stage_marker

MARKER = stage_marker(9).encode()


def run() -> bool:
    results = []
    for size in (300, 4096):
        io = spawn("hello_armhf_global")
        io.sendline(b"A" * size)
        io.shutdown("send")
        out = io.recvall(timeout=8)
        rc = io.poll()
        io.close()
        ok = rc == 0 and f"len={size}".encode() in out
        log.info(f"{size} バイト → len={size} / exit {rc}（クラッシュしない: {ok}）")
        results.append(ok)

    if not all(results):
        log.failure("グローバル変数の溢れで落ちてしまった（.bss の後ろを壊している）")
        return False
    print(MARKER.decode())
    return True
