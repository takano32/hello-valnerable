"""NX 有効のまま libc へ落とす（Lv3）。

Lv2（ASLR のみ）と対になる段階。題材は `hello_vuln_nx` で、`pop_shell_nx()` が
`puts` で libc を漏らし、生 `read` で 2 段目を受けて `.bss` に pivot する。
実装の本体は `lv02_aslr.py` にあり、このモジュールはその経路だけを走らせる
（1段階1モジュールの規則に合わせて切り出した）。
"""
from .common import *  # noqa: F401,F403

from .lv02_aslr import pop_shell_nx


def run() -> bool:
    return bool(pop_shell_nx())
