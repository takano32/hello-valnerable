# -*- coding: utf-8 -*-
"""`lessons.py`（3アーキ共通の講義番号）と各 registry / README の整合。

段階番号はアーキごとに独立しているので、**同じ番号が別の講義**を指す。横に並べる表を
1本に決めておかないと「どこが不足か」が見えなくなる（実際、揃えてみたら armhf に
「既定防御で届かないことの確認」が無いことが分かった）。
"""
import os
import re
import sys

from lessons import ARCHS, LESSONS, gaps

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from levels_aarch64 import registry as AR  # noqa: E402
from levels_x64 import registry as XR  # noqa: E402
from levels_armhf import registry as HR  # noqa: E402

REG = {"aarch64": AR, "x64": XR, "armhf": HR}


def test_every_lesson_id_exists():
    bad = []
    for name, row in LESSONS:
        for arch in ARCHS:
            stage = row.get(arch)
            if stage is not None and stage not in REG[arch].LEVELS:
                bad.append(f"{arch}: 「{name}」の {stage} が registry に無い")
    assert not bad, "\n".join(bad)


def test_every_stage_is_in_some_lesson():
    """登録されている段階が、講義表のどこかに出ていること（表から漏れるのを防ぐ）。"""
    missing = []
    for arch in ARCHS:
        shown = {row.get(arch) for _, row in LESSONS} - {None}
        unlisted = set(REG[arch].LEVELS) - shown
        if unlisted:
            missing.append(f"{arch}: 講義表に無い段階 {sorted(unlisted)}")
    assert not missing, "\n".join(missing)


def test_gap_count_is_reported():
    """未実装の数が想定どおり（増減したらここを直す＝気づける）。"""
    g = gaps()
    assert len(g) == 0, [f"{a}: {n}" for n, a in g]   # 全講義に段階がある（armhf の3つは SKIP 段階）


def test_readme_matrix_matches_lessons():
    """README の「3アーキの対応表」が lessons.py と同じ対応になっているか。"""
    src = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read().splitlines()
    try:
        head = next(i for i, l in enumerate(src) if l.startswith("| 何を示す段階 |"))
    except StopIteration:
        raise AssertionError("README に対応表が無い")
    cols = [c.strip() for c in src[head].strip("|").split("|")][1:]   # aarch64 / x86_64 / armhf
    name_by_col = {"aarch64": "aarch64", "x86_64": "x64", "armhf": "armhf"}
    readme = []
    for line in src[head + 2:]:
        if not line.startswith("|"):
            break
        cells = [c.strip() for c in line.strip("|").split("|")][1:]
        row = {}
        for col, cell in zip(cols, cells):
            m = re.match(r"(Lv\d+[a-z]?|SROP)", cell)
            row[name_by_col[col]] = m.group(1) if m else None
        readme.append(row)
    expect = [row for _, row in LESSONS]
    assert len(readme) == len(expect), f"行数が違う: README {len(readme)} / lessons.py {len(expect)}"
    for i, (got, want) in enumerate(zip(readme, expect), 1):
        assert got == want, f"{i} 行目が違う: README {got} / lessons.py {want}"
