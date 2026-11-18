"""FORTIFY_SOURCE が止めるもの（Lv22）。x64/aarch64 の Lv22 と対。

題材 `hello_armhf_fmt_fortify` は `hello_armhf_fmt.c` を `-O1 -D_FORTIFY_SOURCE=2` で
ビルドしたもの（`-O1` 以上でないと `printf` が `__printf_chk` にならず、FORTIFY が効かない）。

**実測（armhf）**: 3つの顔がはっきり分かれる。

  1. 素の `%p` 連打（位置指定なし）は通る … rc=0、カナリアも漏れる（-O1 でフレームが変わり
     Lv5 の 69 番目ではなく 68 番目に出る）
  2. 位置指定 `%69$p` → `*** invalid %N$ use detected ***` で abort（rc=-6）
  3. `%n` / `%hn` → `*** %n in writable segments detected ***` で abort（rc=-6）

つまり FORTIFY は「書式文字列の読み出し」を止められず、「位置指定」と「書き込み」を止める。
Lv7（GOT 書き換え）の手はここで消える、という対照。
"""
from .common import *

from . import marker as stage_marker

MARKER = stage_marker(22).encode()
BIN = "hello_armhf_fmt_fortify"
ABORT_NDOLLAR = b"*** invalid %N$ use detected ***"
ABORT_N = b"*** %n in writable segments detected ***"


def _run(payload, timeout=8):
    io = spawn(BIN)
    try:
        io.sendline(payload)
        io.shutdown("send")
        out = io.recvall(timeout=timeout)
        rc = io.poll(block=True)
        return out, rc
    finally:
        io.close()


def run() -> bool:
    ok = True

    # 1) 素の %p 連打は通る（読み出しは止められない）
    chain = b".".join([b"%p"] * 70)
    out, rc = _run(chain)
    vals = out.decode(errors="replace").strip().split(".") if rc == 0 else []
    canary = [v for v in vals if v.endswith("00") and v.startswith("0x") and v != "0x0"]
    log.info(f"素の %p 連打: rc={rc}、0x00 で終わる値 {len(canary)} 個（カナリアは漏れる）")
    ok &= rc == 0 and len(vals) >= 60 and len(canary) >= 1

    # 2) 位置指定は abort
    out, rc = _run(b"%69$p")
    # abort は SIGABRT（rc=-6）。メッセージだけだと echo や別経路でも一致し得る。
    hit = ABORT_NDOLLAR in out and rc == -6
    log.info(f"位置指定 %69$p: rc={rc}、abort のメッセージ={hit}")
    ok &= hit

    # 3) 書き込み（%n）は abort
    out, rc = _run(b"%65c%n")
    hit = ABORT_N in out and rc == -6
    log.info(f"%65c%n: rc={rc}、abort のメッセージ={hit}")
    ok &= hit

    if not ok:
        log.failure("FORTIFY の効き方が期待と違う")
        return False
    print(MARKER.decode())
    return True
