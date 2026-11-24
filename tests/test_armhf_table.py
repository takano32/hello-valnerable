"""付録D.3 の armhf 対応表が、台帳（levels_armhf/registry.py）と一致しているか。

表は「段階 / 相当 / 題材 / 実測」の4列。8 段階ぶん振り直したときに表だけ古い番号のまま残り、
Lv12 を「部分 RELRO の GOT」だと思って開くと `g_flag` の書き換えが出る、という状態になった。
段階番号と題材の対応を機械で突き合わせて、同じズレを二度と起こさない。
"""
import pathlib
import re

import pytest

from levels_armhf import LEVELS

ROOT = pathlib.Path(__file__).resolve().parent.parent
ARMHF_DOC = ROOT / "docs" / "cross_qemu.md"


def _table_rows():
    """付録D.3 の armhf 段階一覧表から `(段階番号, バイナリ名, 行)` を抽出する。"""
    text = ARMHF_DOC.read_text(encoding="utf-8")
    start = text.index("| 段階 | 相当 | 題材 | 実測 |")
    rows = []
    for line in text[start:].splitlines():
        if not line.startswith("|"):
            break
        m = re.match(r"\| Lv(\d+) .*?\| `([^`]+)` \|", line)
        if m:
            rows.append((int(m.group(1)), m.group(2), line))
    return rows


def test_every_armhf_stage_has_a_row():
    """armhf の段階一覧表に Lv1〜Lv23 が揃っていること。"""
    nums = {n for n, _, _ in _table_rows()}
    assert nums == set(range(1, 24)), f"表の段階が 1〜23 でない: {sorted(nums)}"


@pytest.mark.parametrize("lv", [f"Lv{n}" for n in range(1, 24)])
def test_row_binary_matches_registry(lv):
    """一覧表の各行の題材バイナリ名が `levels_armhf` 台帳と一致すること。"""
    rows = {n: (binary, line) for n, binary, line in _table_rows()}
    n = int(lv[2:])
    assert n in rows, f"{lv} の行が無い"
    binary, line = rows[n]
    assert binary == LEVELS[lv]["binary"], (
        f"{lv} の題材が台帳と違う: 表={binary} 台帳={LEVELS[lv]['binary']}\n  {line}"
    )
