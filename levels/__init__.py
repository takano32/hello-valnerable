"""aarch64 の段階を1つずつ別モジュールに分けたもの。

`exploit_aarch64.py --level N` はここから N の実装を引いて呼ぶ。
共通部分（定数・起動・checksec・リーク）は `levels.common` にあり、各モジュールは
`from .common import *` で受け取る。
"""
from . import brute, contrast, fmtstr, leakread, rop, simple, srop
from .registry import LEVELS

# 段階 -> 実装。ここに無い段階は simple（期待どおり動くかだけを見る）
DISPATCH = {
    2: lambda: simple.run_simple(2) and contrast.run_level2_contrast(),
    3: lambda: simple.run_simple(3) and contrast.run_level3_contrast(),
    5: fmtstr.run_level5,
    6: leakread.run_level6,
    10: leakread.run_level10,
    11: rop.run_level11,
    12: fmtstr.run_level12,
    13: brute.run_level13,
    14: srop.run_level14,
    15: fmtstr.run_level15,
    16: rop.run_level16,
    17: leakread.run_level17,
    18: brute.run_level18,
    19: fmtstr.run_level19,
    20: rop.run_level20,
    21: rop.run_level21,
}


def run_level(level: int) -> bool:
    """1段階を実行して成否を返す。"""
    fn = DISPATCH.get(level, simple.run_simple)
    return fn() if level in DISPATCH else fn(level)


__all__ = ["LEVELS", "DISPATCH", "run_level"]
