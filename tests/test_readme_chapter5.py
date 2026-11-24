"""第5章（aarch64）の節が、段階と対応しているか。

2026-10-31 のレビューで「第5章は 5.1〜5.26 で 19 段階ぶんしか解説が無い（Lv4 / Lv7 / Lv9 の節が無い）」
が見つかった。段階を足したのに節を書き忘れる、番号を振り直して重複する、をここで止める。
"""

import re
from pathlib import Path

from levels_aarch64 import LEVELS

CHAPTER5_DOC = Path(__file__).resolve().parents[1] / "docs" / "aarch64.md"


def _chapter5_headings(text: str) -> list:
    """第 5 章見出しブロックから `### 5.x. タイトル` の組をすべて抽出する。"""
    start = text.index("\n## 5. ")
    end = text.index("\n## 6. ") if "\n## 6. " in text else len(text)
    return re.findall(r"^### (5\.\d+)\. (.+)$", text[start:end], re.M)


def test_chapter5_numbering_is_contiguous():
    """第 5 章の節番号が 1 からの連番で飛びや重複が無いこと。"""
    nums = [int(n.split(".")[1]) for n, _ in _chapter5_headings(CHAPTER5_DOC.read_text(encoding="utf-8"))]
    assert nums == list(range(1, len(nums) + 1)), f"第5章の節番号が飛んでいる/重複している: {nums}"


def test_every_aarch64_stage_has_a_section():
    """Lv2〜Lv23 は各段階が独立した 5.x 節見出しの先頭にあること（T398）。

    Lv1 だけは例外で、5.1〜5.5（`main` 単体では取れない理由と `scanf` / 緩和策）が受け持つ。
    """
    headings = _chapter5_headings(CHAPTER5_DOC.read_text(encoding="utf-8"))
    by_lv: dict[str, list[str]] = {}
    for num, title in headings:
        m = re.match(r"^(Lv\d+)\b", title)
        if m:
            by_lv.setdefault(m.group(1), []).append(f"{num} {title}")

    missing = [key for key in LEVELS if key != "Lv1" and key not in by_lv]
    dup = {k: v for k, v in by_lv.items() if len(v) > 1}
    assert not missing, f"第5章に独立した節見出しが無い段階: {missing}"
    assert not dup, f"第5章で同じ段階を見出し先頭で重複させている: {dup}"
