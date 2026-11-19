"""番外: `scanf("%255s")` の正しい書き方では溢れない（Lv8）。

題材: `hello_aarch64_safe`（幅指定 `%255s`、Full RELRO / Canary=yes / NX=yes / PIE=yes）

構造（実体は `levels_aarch64/expect.py` の `run_simple(8)`）:
  1. `char buf[256]` に対し `scanf("%255s", buf)` で幅上限 255 文字（+ NUL 終端 1B = 256B）を指定した題材へ、
     300 バイトおよび 4096 バイトの `'A'` 連続入力を送る。
  2. 1 回の読み取りが必ず `len=255` で切り詰められ、残りは次ループの `scanf` に回って `exit 0` で終わることを確認する。
  3. 陰性対照として、幅指定の無い `hello_aarch64_prot` に同じ 300 バイトを送ると
     `*** stack smashing detected ***`（`rc == -6`）で abort することを突き合わせる（T286 / T353）。
"""

from .common import *
from .expect import run_simple


def run() -> bool:
    """幅指定 `scanf("%255s")` により 300B/4096B 入力が 255 文字で切り詰められ溢れないことを対照付きで確認する。"""
    return run_simple(8)
