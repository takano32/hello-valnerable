"""README 冒頭の「難易度のはしご」が、x64 の全レベルを載せているかを見る。

この表は手で維持しているので、レベルを足したときに 1 行だけ抜けることがある
（実際にレベル 14 / 15 が抜けていた）。表のリンク先が実在することも併せて確かめる。
"""
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
README = os.path.join(ROOT, "README.md")


def _ladder_rows():
    """難易度のはしご表から `(レベル番号, アンカー)` 一覧を抽出する。"""
    with open(README, encoding="utf-8") as fp:
        lines = fp.read().splitlines()
    start = next(i for i, l in enumerate(lines) if l.startswith("### 難易度のはしご"))
    rows = []
    for line in lines[start:]:
        if line.startswith("## "):
            break
        m = re.match(r"^\| \[(\d+)\]\(#([^)]+)\)", line)
        if m:
            rows.append((int(m.group(1)), m.group(2)))
    return rows


def test_ladder_lists_every_x64_level():
    """はしご表が昇順で第4章の全レベル節を網羅していること。"""
    rows = _ladder_rows()
    assert rows, "難易度のはしごが見つからない"
    numbers = [n for n, _ in rows]
    assert numbers == sorted(numbers), f"レベルの並びが昇順でない: {numbers}"
    # 章の「### レベル N:」の本数を正とする（表の行数から推測すると 1 ずれる）
    with open(README, encoding="utf-8") as fp:
        text = fp.read()
    chapters = [int(m.group(1)) for m in re.finditer(r"^### レベル (\d+):", text, re.M)]
    assert chapters, "「### レベル N:」の見出しが無い"
    missing = set(chapters) - set(numbers)
    assert not missing, f"はしごに抜けているレベル: {sorted(missing)}"


def test_ladder_anchors_resolve():
    """はしご表の全リンク先アンカーが実在の見出し slug に解決すること。"""
    import sys
    sys.path.insert(0, os.path.join(ROOT, "tools"))
    import check_readme

    with open(README, encoding="utf-8") as fp:
        src = fp.read()
    slugs = {check_readme.slug(t) for _, t in
             [(len(m.group(1)), m.group(2)) for m in re.finditer(r"^(#{1,4}) (.+)$", src, re.M)]}
    bad = [a for _, a in _ladder_rows() if a not in slugs]
    assert not bad, f"はしごのリンクが切れている: {bad}"
