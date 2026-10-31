"""緩和策なし → スタック上のコードで PC を奪う（Lv1）。

aarch64 の Lv1 と目的は同じだが、ARM32 は `x29/x30` ではなく `lr` と
`pop {r4, pc}` で戻るので、奪う位置も飛ばし方も違う。

- 260 バイトで保存 lr の位置（`pop {r4, pc}` の pc）に届く
- 復帰先は `bx sp` ガジェット（0x00010488）。`pc` を pop した直後の sp は buf+264 を
  指すので、そこに置いたコードが走る
- 復帰先のアドレスを直接書かないのは、buf のアドレス（qemu では 0x40800c90）に
  0x0c が入っていて **scanf がそこで切れる**から。ガジェットのアドレス
  （0x00010488）は空白バイトを含まない
- 走らせるのは `exit(7)` するだけのコード。対話シェルにしないのは、題材が EOF で
  しか return しないため、シェルを起こす時点で stdin が閉じているから
"""
from .common import *  # noqa: F401,F403

from . import marker as stage_marker

MARKER = stage_marker(1).encode()


def run() -> bool:
    gadget = gadget_address()
    if gadget != GADGET_JUMP_SP:
        log.failure(f"bx sp ガジェットのアドレスが {gadget:#x}（台帳は {GADGET_JUMP_SP:#x}）")
        return False

    sc = shellcode()
    if any(b in (9, 10, 11, 12, 13, 32) for b in sc):
        log.failure("コードに scanf が切る空白バイトが入っている")
        return False

    if not runs_code("hello_armhf"):
        log.failure("コードが走らない（戻り先が効いていない）")
        return False
    print(MARKER.decode())
    return True
