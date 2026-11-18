"""README の「3アーキの対応表」に出てくる段階名が、実在するかを見る。

表は手で書いているので、段階を改名・削除したときに片方だけ古くなりやすい。
ここでは表の各行の aarch64 / x86_64 / armhf 列から `LvN` を拾って、
それぞれの registry に存在することを確かめる（「なし」などの語は無視する）。
"""
import os
import re

from levels_aarch64 import LEVELS as A
from levels_x64 import LEVELS as X
from levels_armhf import LEVELS as H

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COLS = {"aarch64": A, "x86_64": X, "armhf": H}


def _matrix_rows():
    """対応表のデータ行を (列名, セル) のリストとして返す。"""
    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as fp:
        lines = fp.read().splitlines()
    try:
        head = next(i for i, l in enumerate(lines) if l.startswith("| 何を示す段階 |"))
    except StopIteration:
        return []
    names = [c.strip() for c in lines[head].strip("|").split("|")][1:]   # 先頭は見出し列
    rows = []
    for line in lines[head + 2:]:
        if not line.startswith("|"):
            break
        cells = [c.strip() for c in line.strip("|").split("|")][1:]
        rows.extend(zip(names, cells))
    return rows


def test_matrix_rows_exist():
    """対応表に記載されたすべての段階名が該当アーキの registry に存在すること。"""
    rows = _matrix_rows()
    assert rows, "対応表が見つからない（見出しが変わった？）"
    bad = []
    for arch, cell in rows:
        assert arch in COLS, f"未知の列: {arch}"
        for stage in re.findall(r"Lv\d+[a-z]?|SROP", cell):
            if stage not in COLS[arch]:
                bad.append(f"{arch}: {stage} は registry に無い（セル: {cell}）")
    assert not bad, "\n".join(bad)


def test_matrix_covers_every_stage():
    """主要な段階が表に一度は出ていること（表から段階が抜け落ちるのを防ぐ）。"""
    shown = {arch: set() for arch in COLS}
    for arch, cell in _matrix_rows():
        shown[arch] |= set(re.findall(r"Lv\d+[a-z]?|SROP", cell))
    # 番外（安全な書き方・グローバル・ret2win）は載っている前提で、全部の段階を要求する
    for arch, levels in COLS.items():
        missing = set(levels) - shown[arch]
        assert not missing, f"{arch}: 表に出てこない段階 {sorted(missing)}"
