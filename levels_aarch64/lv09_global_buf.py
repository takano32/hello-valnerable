"""番外: グローバル配列（`.bss`）にはカナリアが付かない（Lv9）。

題材: `hello_aarch64_global`（`static char buf[256]` in `.bss`、Full RELRO / Canary=no / NX=yes / PIE=yes）

構造（実体は `levels_aarch64/expect.py` の `run_simple(9)`）:
  1. スタックフレーム上に配列が無いので、`-fstack-protector-strong` でもカナリアは挿入されない（`canary=no`）。
  2. 300 バイトを送ると `.bss` 内で溢れつつもスタック上の保存 `x30` には触れず、300 個の `'A'` を全文 echo して `exit 0` になる。
  3. 4096 バイトを送ると `.bss` の後端（未マップ領域）を踏み抜いて `SIGSEGV`（`rc == -11`）で落ちる。
  4. 陰性対照として、スタック配列＋カナリアの `hello_aarch64_prot` に同じ 300 バイトを送ると
     `SIGABRT`（`rc == -6`）になることを突き合わせる（T286 / T353）。
"""

from .common import *
from .expect import run_simple


def run() -> bool:
    """`.bss` グローバル配列での 300B 溢れ（exit 0・全文 echo）と 4096B 未マップ到達（SIGSEGV）を対照付きで確認する。"""
    return run_simple(9)
