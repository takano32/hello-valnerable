#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""3アーキの段階を1枚の表にして出す（`make list`）。

既定は **講義番号（`lessons.py`）で横に揃えた表**。同じ行が同じ講義で、そのアーキに
無い講義は `—`（不足が一目で分かる）。`--by-arch` を付けると従来の「アーキごとの縦一覧」
（題材・緩和策・説明つき）。
"""
import os
import sys

# `python3 tools/list_stages.py` で走らせると sys.path が tools/ になるので、
# リポジトリ直下（registry と lessons.py のある場所）を足す。
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from lessons import ARCHS, LESSONS, gaps  # noqa: E402
from levels_aarch64 import registry as AR  # noqa: E402
from levels_x64 import registry as XR  # noqa: E402
from levels_armhf import registry as HR  # noqa: E402

REG = {"aarch64": AR, "x64": XR, "armhf": HR}
ORDER_ATTR = {"aarch64": None, "x64": "ORDER", "armhf": "ORDER"}


def _order(arch):
    reg = REG[arch]
    attr = ORDER_ATTR[arch]
    # aarch64 の registry は LEVELS の挿入順がそのまま段階順（x64 / armhf は ORDER を持つ）
    return list(getattr(reg, attr)) if attr else list(reg.LEVELS)


def aligned() -> int:
    """講義番号で横に揃えた表。"""
    print(f"{'#':<3} {'講義':<32} " + " ".join(f"{a:<11}" for a in ARCHS))
    print("-" * (3 + 33 + 12 * len(ARCHS)))
    for i, (name, row) in enumerate(LESSONS, 1):
        cells = " ".join(f"{(row.get(a) or '—'):<11}" for a in ARCHS)
        print(f"{i:<3} {name:<32} {cells}")
    g = gaps()
    print()
    print(f"未実装 {len(g)} 件: " + "、".join(f"{a} の「{n}」" for n, a in g))
    return 0


def by_arch() -> int:
    """アーキごとの縦一覧（題材・緩和策・説明）。"""
    total = 0
    for arch in ARCHS:
        order = _order(arch)
        print(f"== {arch}（{len(order)} 段階）")
        print(f"{'段階':<6} {'題材':<28} {'緩和策':<34} 説明")
        for key in order:
            e = REG[arch].LEVELS[key]
            mitigations = " ".join(f"{k}={v}" for k, v in e["expect"].items())
            desc = e["desc"]
            if len(desc) > 60:
                desc = desc[:59] + "…"
            print(f"{key:<6} {e['binary']:<28} {mitigations:<34} {desc}")
        print()
        total += len(order)
    counts = " / ".join(f"{a} {len(_order(a))}" for a in ARCHS)
    print(f"合計 {total} 段階（{counts}）")
    return 0


def main() -> int:
    return by_arch() if "--by-arch" in sys.argv[1:] else aligned()


if __name__ == "__main__":
    sys.exit(main())
