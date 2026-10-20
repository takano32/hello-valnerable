"""aarch64 の段階を1つずつ別モジュールに分けたもの（`levels_x64/` と同じ形）。

`exploit_aarch64.py --level N` はここから N の実装を引いて呼ぶ。
共通部分（定数・起動・checksec・リーク）は `levels.common` にあり、各モジュールは
`from .common import *` で受け取る。台帳は `levels.registry.LEVELS`。
"""
import importlib

from .registry import LEVELS


def load(level: int):
    """段階 -> モジュール（遅延 import。1段階だけ動かすときに他を読み込まない）。"""
    if level not in LEVELS:
        raise KeyError(f"未知の段階: {level}（--list で一覧）")
    return importlib.import_module(f"{__name__}.lv{level:02d}_{LEVELS[level]['mod']}")


def marker(level: int):
    return LEVELS[level]["marker"]


def run_level(level: int) -> bool:
    """1段階を実行して成否を返す。"""
    return load(level).run()


__all__ = ["LEVELS", "load", "marker", "run_level"]
