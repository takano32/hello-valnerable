"""README に書いた「引き算の例」が実際に合っているかを機械で見張る。

`libc_base = 0x... − 0x... = 0x...` のような例は、値を作り直したときに片方だけ
直して残りが古いままになりやすい（実測: Lv5 の例で `0x7c94cba8eb40 − 0x2a601` が
`0x7c94cb400000` にならない、という食い違いを実際に踏んだ。T320）。

ここでは README 中の `A − B = C` を全部拾って、Python の整数で検算する。
"""
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
README = ROOT / "README.md"

# `0xAAA − 0xBBB = 0xCCC`（`-` も受ける。前後の語も捕まえて、ベースの行かを見る）
PAT = re.compile(
    r"(?P<lhs>[A-Za-z_][A-Za-z0-9_]*)\s*=\s*"
    r"(?P<a>0x[0-9a-fA-F]+)\s*[−-]\s*(?P<b>0x[0-9a-fA-F]+)\s*=\s*(?P<c>0x[0-9a-fA-F]+)"
)


def _cases():
    """README から `lhs = a - b = c` の 16 進数演算例をすべて抽出する。"""
    text = README.read_text(encoding="utf-8")
    return [(m.group("lhs"), int(m.group("a"), 16), int(m.group("b"), 16), int(m.group("c"), 16))
            for m in PAT.finditer(text)]


def test_readme_has_some_arithmetic_examples():
    """拾えていること自体を固定する（正規表現が腐ったら気づけるように）。"""
    assert _cases(), "README の引き算の例を1つも拾えていない"


@pytest.mark.parametrize("lhs,a,b,c", _cases() or [("", 0, 0, 0)])
def test_subtraction_is_correct(lhs, a, b, c):
    """抽出された各 16 進引き算例の値 `a - b == c` が正しいこと。"""
    assert a - b == c, f"{lhs} = {a:#x} − {b:#x} = {c:#x} だが実際は {a - b:#x}"


def test_bases_are_page_aligned():
    """`..._base` と名付けた行の右辺はページ境界であること（libc / PIE のベース）。"""
    bad = [(lhs, c) for lhs, _a, _b, c in _cases() if "base" in lhs and c % 0x1000]
    assert not bad, f"ページ境界でないベース: {[(l, hex(c)) for l, c in bad]}"
