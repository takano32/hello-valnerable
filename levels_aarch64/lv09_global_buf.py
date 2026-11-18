"""番外: グローバル配列にはカナリアが付かない（Lv9）。"""

from .common import *


from .expect import run_simple


def run() -> bool:
    return run_simple(9)
