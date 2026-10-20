"""x64 の段階を1つずつ別モジュールに分けたもの。

`exploit_x64.py --level Lv15` はここから実装を引いて呼ぶ。
共通部分（pty の対話補助・maps からのベース取得・qemu 越しの起動）は
`levels_x64.common` にあり、各モジュールは `from .common import *` で受け取る。
"""
import importlib

from .registry import LEVELS, ORDER


def load(name: str):
    """段階名 -> モジュール（遅延 import。1段階だけ動かすときに他を読み込まない）。"""
    if name not in LEVELS:
        raise KeyError(f"未知の段階: {name}（--list で一覧）")
    return importlib.import_module(f"{__name__}.{LEVELS[name][0]}")


def marker(name: str) -> str:
    return LEVELS[name][1]


def run_level(name: str) -> bool:
    """1段階を実行して成否を返す。"""
    return load(name).run()


__all__ = ["LEVELS", "ORDER", "load", "marker", "run_level"]
