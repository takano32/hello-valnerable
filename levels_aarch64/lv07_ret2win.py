"""番外: `win()` をリターンアドレス経由で呼ぶ ret2win（Lv7）。

題材: `hello_aarch64_win`（`-fno-stack-protector -no-pie`、Canary=no / NX=yes / PIE=no / ASLR=on）

構造（実体は `levels_aarch64/expect.py` の `run_simple(7)`）:
  1. カナリアと PIE が無効なため、ASLR が有効でも `.text` 内の `win()` アドレスは固定。
  2. `b"A" * 264 + p64(elf.symbols["win"])` に空白バイトが無いことを `clean()` で確かめて送出する。
  3. `win()` 内の `system("id; uname -m; echo PWNED_RET2WIN_AARCH64")` が実行されることを確認する（T286）。
"""

from .common import *
from .expect import run_simple


def run() -> bool:
    """No PIE・Canary 無しの `hello_aarch64_win` で保存 `x30` を `win()` に書き換えて到達を確認する。"""
    return run_simple(7)
