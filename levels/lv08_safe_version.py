"""番外: scanf("%255s") の正しい書き方では溢れない（Lv8）。"""

from .common import *  # noqa: F401,F403


from .expect import run_simple


def run() -> bool:
    return run_simple(8)
