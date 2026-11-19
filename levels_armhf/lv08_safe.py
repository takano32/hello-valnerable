"""番外: 正しい書き方（`%255s`）なら溢れない（Lv8）。

題材 `hello_armhf_safe` は `scanf("%255s")` で、buf[256] に対して 255 文字 + NUL。
300 バイトでも 4096 バイトでも読み取りは 255 文字で切り詰められ、canary にも
保存レジスタにも届かない。溢れる題材（Lv1）との対照。

「幅指定を1つ足すだけで止まる」ことを、同じ大きさの入力を食わせて確かめる。
"""
from .common import *

from . import marker as stage_marker

MARKER = stage_marker(8).encode()


def run() -> bool:
    for size in (300, 4096):
        out, rc = send_and_collect(
            spawn("hello_armhf_safe"), b"A" * size, timeout=8.0, decode=False, block=False
        )

        truncated = b"len=255 " in out
        if not truncated or rc != 0:
            log.failure(f"{size} バイト: 切り詰め={truncated} rc={rc}")
            return False
        log.info(f"{size} バイト → len=255 に切り詰められ、exit 0")

    # 陰性対照: 幅指定の無い `hello_armhf_prot` に同じ 300 バイトを流すと canary で SIGABRT (-6) になる（T353）。
    ctrl_out, ctrl_rc = send_and_collect(spawn("hello_armhf_prot"), b"A" * 300, timeout=8, decode=False, block=True)
    aborted = ctrl_rc == -6 and b"stack smashing" in ctrl_out
    log.info(f"対照 hello_armhf_prot（幅指定なし）300 バイト → rc={ctrl_rc} stack smashing={aborted}")
    if not aborted:
        log.failure(f"対照の hello_armhf_prot が canary abort しなかった（rc={ctrl_rc}）")
        return False

    print(MARKER.decode())
    return True
