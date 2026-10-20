"""既定防御（Canary/PIE/NX）。リーク口が無く届かないことの確認（Lv4）。"""

from .common import *  # noqa: F401,F403


from .expect import run_simple


def run() -> bool:
    return run_simple(4)
