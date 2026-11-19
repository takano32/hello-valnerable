"""NX はスタック上のコードを止める（Lv3）。

Lv1〜Lv2 の攻撃は「スタックに置いたコードを走らせる」形なので、スタックが実行
できなければ成立しない。同じペイロードを2つの題材に撃つ:

  - `hello_armhf`    … `-z execstack`。スタックが RWE なので置いたコードが走る（exit 7）
  - `hello_armhf_nx` … execstack 無し。スタックは RW なので同じペイロードは SIGSEGV

アドレスは要らない（`bx sp` で buf+264 に飛ぶだけ）ので、NX の効果だけを切り分けられる。
NX を回避するには ret2libc か ROP が要るが、armhf には未実装（README 付録D.3）。
"""
from .common import *

from . import marker as stage_marker

MARKER = stage_marker(3).encode()


def run() -> bool:
    if not runs_code("hello_armhf"):
        log.failure("execstack 側で走らない（Lv1 の前提が崩れている）")
        return False
    log.info("execstack: スタック上のコードが走った")

    if not crashes_with_segv("hello_armhf_nx"):
        log.failure("NX 版が SIGSEGV (-11) で止まらなかった（スタックが実行可能？）")
        return False
    log.info("NX: 同じペイロードはスタック実行で SIGSEGV (-11) になり止まる")

    print(MARKER.decode())
    return True
