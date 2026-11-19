"""既定防御（Canary/PIE/NX/Full RELRO）。リーク口が無く届かないことの確認（Lv4）。

題材: `hello_aarch64_prot`（既定防御フル: Full RELRO / Canary=yes / NX=yes / PIE=yes / ASLR=on）

構造（実体は `levels_aarch64/expect.py` の `run_simple(4)`）:
  1. Lv1 と同じ `b"A" * 264 + p64(gadget_exec_cmd)` を単発で送り込む。
  2. リターンアドレス（`x30`）に到達する手前でスタックカナリアが破壊されるため、
     第 1 壁の `__stack_chk_fail` が発火して `*** stack smashing detected ***`（`SIGABRT`, `rc == -6`）で停止する。
  3. ガジェット側の出力（`GADGET_EXEC_UNEXPECTED`）が一切出ないことと `rc == -6` を確認し、
     `NO_PWN_ALL_MITIGATIONS_AARCH64` を出力する（T286 / T351）。
"""

from .common import *
from .expect import run_simple


def run() -> bool:
    """既定防御フルの `hello_aarch64_prot` が第1壁のカナリア検知（SIGABRT, rc=-6）で止まることを確認する。"""
    return run_simple(4)
