"""PIE は固定アドレスを無効化する（Lv2）。

Lv1 の攻撃は「`bx sp` ガジェットのアドレス（0x00010488）を決め打ちする」形なので、
PIE が有効だとそのアドレスには何も無くて落ちる。同じペイロードを2つの題材に撃って
切り分ける:

  - `hello_armhf`      … No PIE。`0x00010488` に `bx sp` があるのでコードが走る（exit 7）
  - `hello_armhf_aslr` … PIE。ベースがずれるので同じアドレスは無効（SIGSEGV）

**この段階が示すのは PIE の効果であって ASLR ではない。** qemu-arm はゲストの ASLR を
効かせない（PIE ベースも libc のアドレスも 5/5 同じ、`setarch -R` でも同じ）ので、
「毎回アドレスが変わる」ことは qemu 上では観察できない。ネイティブの armhf 実機が
無い以上、ここは PIE の有無だけを見る（実測は README 付録D.3）。
"""
from .common import *

from . import marker as stage_marker

MARKER = stage_marker(2).encode()


def run() -> bool:
    if not runs_code("hello_armhf"):
        log.failure("No PIE で走らない（Lv1 の前提が崩れている）")
        return False
    log.info("No PIE: 固定アドレス 0x%x でコードが走った" % GADGET_JUMP_SP)

    if not crashes_with_segv("hello_armhf_aslr"):
        log.failure("PIE 版が SIGSEGV (-11) で止まらなかった")
        return False
    log.info("PIE: 同じ固定アドレスでは SIGSEGV (-11) で止まる")

    print(MARKER.decode())
    return True
