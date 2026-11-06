"""PIE の部分書き換えは qemu では意味を持たない（Lv18・理由つき SKIP）。

aarch64 Lv18 / x64 Lv18 は「ベースが 64KB 境界でしか揃わないので、下位 2 バイトだけ
書き換えて 16 通り総当たりする」段階。**qemu-arm はゲストの PIE ベースを固定**するので、
総当たりが成立しない（Lv2 で実測したのと同じ性質）。

**実測（この段階が確かめること）**: `hello_armhf_fmt` の PIE 戻り先（`%71$p`）が
3 回とも同じ値になる。
"""
from pwn import ELF, context  # noqa: F401

from .common import *  # noqa: F401,F403

REASON = "qemu-arm はゲストの PIE ベースを固定するので、下位2バイトの総当たりが成立しない"


def run() -> bool:
    elf = ELF(binary("hello_armhf_fmt"), checksec=False)
    seen = []
    for _ in range(3):
        io = spawn("hello_armhf_fmt")
        io.sendline(b"%71$p")
        io.shutdown("send")
        # この題材は改行を出さないので recvline では取れない（実測: 8 バイトだけ返る）
        out = io.recvall(timeout=4).decode(errors="replace").strip()
        io.close()
        try:
            seen.append(int(out.split()[0], 16))
        except (ValueError, IndexError):
            log.failure(f"リークを解釈できなかった: {out!r}")
            return False
    log.info("PIE 戻り先（%71$p）: " + " ".join(f"{v:#x}" for v in seen))
    if len(set(seen)) == 1:
        base = seen[0] - 0x7a3
        log.success(f"ベースが固定（{base:#x}）＝ 総当たりの余地が無い（{REASON}）")
        return True
    log.failure("PIE ベースが毎回変わった（前提が変わったので SKIP の根拠を見直す）")
    return False
