"""既定の防御がそろっていると「何も起きない」ことを見る（Lv4）。

aarch64 の Lv4 / x64 の Lv4 と対。題材 `hello_armhf_prot` は
**canary + PIE + NX + Full RELRO** のフル装備で、`win()` も置いてある。

やること: Lv1（緩和なし）で勝てたのと同じ「戻り先を `win` にする」ペイロードを撃ち、
**勝てない**（canary が壊れて `*** stack smashing detected ***` で abort する）ことを
確かめる。「防御を1枚外すと何が楽になるか」を、ここから Lv5 以降で1つずつ見ていく。

**実測**: 300 バイト流すと `rc=-6 (SIGABRT)` で `*** stack smashing detected ***`。
`win` のアドレスは PIE なので分からないうえ、canary も分からないので戻り先に届かない。
"""
from pwn import ELF

from .common import *

from . import marker as stage_marker

# 「勝ててしまった」ことを示す文字列は C 側の win() が出すので台帳の外。
# 段階の成功は「勝てないこと」なので、台帳の marker は NO_PWN_ARMHF_LV4。
WON_MARKER = b"PWNED_ARMHF_LV4"
BIN = "hello_armhf_prot"


def run() -> bool:
    elf = ELF(binary(BIN), checksec=False)
    win = elf.symbols["win"]
    log.info(f"win = {win:#x}（PIE なので実行時アドレスは別）")

    # Lv1 と同じ形のペイロード。ただし PIE なので win の生アドレスは当たらない。
    out, rc = send_and_collect(
        spawn(BIN), b"A" * 260 + p32(win & 0xFFFFFFFF), timeout=6.0, decode=False, block=True
    )

    smashed = rc == -6 and b"stack smashing detected" in out
    won = WON_MARKER in out
    log.info(f"rc={rc} / stack smashing={smashed} / 勝てた={won}")

    if won:
        log.failure("既定防御なのに勝ててしまった（題材のビルドを確認）")
        return False
    if not smashed:
        log.failure("canary で落ちなかった（期待: stack smashing detected）")
        return False
    # 既定防御フルのうち、リーク無し単発送信で最初に発火するのは Stack Canary（SIGABRT, rc=-6）。
    # PIE / NX 単体の阻止効果は Lv2 / Lv3 の 1 フラグ差対照で個別に実証済み（T351）。
    log.success("既定の防御下では第1壁（canary abort, rc=-6）で止まり、Lv1 の手は通らない（PIE/NX 単体は Lv2/Lv3 で対照済み）")
    print(stage_marker(4))
    return True
