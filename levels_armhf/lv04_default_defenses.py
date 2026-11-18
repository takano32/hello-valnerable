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
    io = spawn(BIN)
    try:
        io.sendline(b"A" * 260 + p32(win & 0xFFFFFFFF))
        io.shutdown("send")
        out = io.recvall(timeout=6)
        rc = io.poll(block=True)
    finally:
        io.close()

    smashed = rc == -6 and b"stack smashing detected" in out
    won = WON_MARKER in out
    log.info(f"rc={rc} / stack smashing={smashed} / 勝てた={won}")

    if won:
        log.failure("既定防御なのに勝ててしまった（題材のビルドを確認）")
        return False
    if not smashed:
        log.failure("canary で落ちなかった（期待: stack smashing detected）")
        return False
    log.success("既定の防御（canary + PIE + NX + Full RELRO）では、Lv1 の手は通らない")
    print(stage_marker(4))
    return True
