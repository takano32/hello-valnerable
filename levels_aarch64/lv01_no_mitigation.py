"""緩和策なし・ASLR 無効。固定ガジェットで一撃（Lv1）。"""

from .common import *


from .expect import run_simple


def run() -> bool:
    return run_simple(1)
