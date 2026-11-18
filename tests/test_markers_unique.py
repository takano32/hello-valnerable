"""マーカーは段階ごとに一意か。

verify は「台帳の marker が出力に出たか」で PASS/FAIL を決める。同じ文字列を複数の段階が
共有していると、その段階の攻撃が失敗しても別経路の出力で通ってしまう余地が残る。
（2026-10-31: aarch64 は PWNED_AARCH64 を6段階、PWNED_ROP_AARCH64 を3段階が共有していた）
"""

import pytest

from levels_aarch64 import LEVELS as LEVELS_A
from levels_armhf import LEVELS as LEVELS_H
from levels_x64 import LEVELS as LEVELS_X


@pytest.mark.parametrize("name,levels", [("aarch64", LEVELS_A), ("x64", LEVELS_X), ("armhf", LEVELS_H)])
def test_markers_are_unique(name, levels):
    """各アーキの registry 内で空・重複した marker が無いこと。"""
    seen = {}
    dup = []
    for key, e in levels.items():
        m = (e.get("marker") or "").strip()
        assert m, f"{name} {key}: marker が空"
        if m in seen:
            dup.append((m, seen[m], key))
        seen[m] = key
    assert dup == [], f"{name}: マーカーが重複している: {dup}"


def test_markers_are_globally_unique_across_arches():
    """アーキ間でもマーカー文字列を重複させない（T254）。"""
    seen = {}
    dup = []
    for name, levels in [("aarch64", LEVELS_A), ("x64", LEVELS_X), ("armhf", LEVELS_H)]:
        for key, e in levels.items():
            m = (e.get("marker") or "").strip()
            tag = f"{name}/{key}"
            if m in seen:
                dup.append((m, seen[m], tag))
            seen[m] = tag
    assert dup == [], f"アーキ間でマーカーが重複している: {dup}"
