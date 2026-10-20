"""番外: win() をリターンアドレス経由で呼ぶ（Lv7）。"""

from .common import *  # noqa: F401,F403


from .expect import run_simple


def run() -> bool:
    return run_simple(7)
