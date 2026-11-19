"""緩和策なし・ASLR 無効。固定ガジェットで一撃（Lv1）。

題材: `hello_aarch64`（`-fno-stack-protector -no-pie -z execstack`、ASLR 無効）
緩和策: Partial RELRO / Canary=no / NX=no / PIE=no / ASLR=off

構造（実体は `levels_aarch64/expect.py` の `run_simple(1)`）:
  1. `vuln()` の `char buf[256]` と `main` の保存 `x29`（8B）を埋める `b"A" * 264`（`OFFSET`）の直後に、
     No PIE で固定配置されている `gadget_exec_cmd_lv1` の 8 バイトアドレスを置く。
  2. `scanf("%s", buf)` が空白バイト（`0x09`〜`0x0d`, `0x20`）で切れないことを `clean()` で事前検査する。
  3. 標準入力を EOF で閉じて `vuln` → `main` の epilogue（`ldp x29, x30, [sp], #... ; ret`）を発火させ、
     `PWNED_AARCH64_LV1` が出力されることを確認する（T286）。
"""

from .common import *
from .expect import run_simple


def run() -> bool:
    """緩和策なし・ASLR 無効の `hello_aarch64` に対し、264B + 固定ガジェットで制御奪取を確認する。"""
    return run_simple(1)
