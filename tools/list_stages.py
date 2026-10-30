#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""3アーキの段階を1枚の表にして出す（`make list`）。

各入口の `--list` は自分のアーキしか出さないので、全体像を掴む用に横断の一覧を用意する。
段階名・題材・有効な緩和策・説明を、registry から直に読む（README の表とは独立）。
"""
import os
import sys

# `python3 tools/list_stages.py` で走らせると sys.path が tools/ になるので、
# リポジトリ直下（registry のある場所）を足す。
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from levels_aarch64 import registry as AR  # noqa: E402
from levels_x64 import registry as XR  # noqa: E402
from levels_armhf import registry as HR  # noqa: E402

ARCHS = (
    # aarch64 の registry は LEVELS の挿入順がそのまま段階順（x64 / armhf は ORDER を持つ）
    ("aarch64", AR, list(AR.LEVELS)),
    ("x86_64", XR, XR.ORDER),
    ("armhf", HR, HR.ORDER),
)


def main() -> int:
    total = 0
    for arch, reg, order in ARCHS:
        print(f"== {arch}（{len(order)} 段階）")
        print(f"{'段階':<6} {'題材':<28} {'緩和策':<34} 説明")
        for key in order:
            e = reg.LEVELS[key]
            mitigations = " ".join(f"{k}={v}" for k, v in e["expect"].items())
            desc = e["desc"]
            if len(desc) > 60:
                desc = desc[:59] + "…"
            print(f"{key:<6} {e['binary']:<28} {mitigations:<34} {desc}")
        print()
        total += len(order)
    print(f"合計 {total} 段階（aarch64 {len(ARCHS[0][2])} / x86_64 {len(ARCHS[1][2])} / armhf {len(ARCHS[2][2])}）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
