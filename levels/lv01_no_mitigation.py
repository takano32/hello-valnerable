"""緩和策なし・ASLR 無効。固定ガジェットで一撃（Lv1）。"""

from .common import *  # noqa: F401,F403


from .expect import run_simple


def run() -> bool:
    return run_simple(1)
