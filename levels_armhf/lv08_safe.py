"""番外: 正しい書き方（`%255s`）なら溢れない（Lv8）。

題材 `hello_armhf_safe` は `scanf("%255s")` で、buf[256] に対して 255 文字 + NUL。
300 バイトでも 4096 バイトでも読み取りは 255 文字で切り詰められ、canary にも
保存レジスタにも届かない。溢れる題材（Lv1）との対照。

「幅指定を1つ足すだけで止まる」ことを、同じ大きさの入力を食わせて確かめる。
"""
from .common import *  # noqa: F401,F403

from . import marker as stage_marker

MARKER = stage_marker(8).encode()


def run() -> bool:
    for size in (300, 4096):
        io = spawn("hello_armhf_safe")
        io.sendline(b"A" * size)
        io.shutdown("send")
        out = io.recvall(timeout=8)
        rc = io.poll()
        io.close()

        truncated = b"len=255 " in out
        if not truncated or rc != 0:
            log.failure(f"{size} バイト: 切り詰め={truncated} rc={rc}")
            return False
        log.info(f"{size} バイト → len=255 に切り詰められ、exit 0")

    print(MARKER.decode())
    return True
