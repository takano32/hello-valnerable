"""第5章（aarch64）の節が、段階と対応しているか。

2026-10-31 のレビューで「第5章は 5.1〜5.26 で 19 段階ぶんしか解説が無い（Lv4 / Lv7 / Lv9 の節が無い）」
が見つかった。段階を足したのに節を書き忘れる、番号を振り直して重複する、をここで止める。
"""

import re
from pathlib import Path

from levels_aarch64 import LEVELS

README = Path(__file__).resolve().parents[1] / "README.md"


def _chapter5_headings(text: str) -> list:
    start = text.index("\n## 5. ")
    end = text.index("\n## 6. ")
    return re.findall(r"^### (5\.\d+)\. (.+)$", text[start:end], re.M)


def test_chapter5_numbering_is_contiguous():
    nums = [int(n.split(".")[1]) for n, _ in _chapter5_headings(README.read_text())]
    assert nums == list(range(1, len(nums) + 1)), f"第5章の節番号が飛んでいる/重複している: {nums}"


def test_every_aarch64_stage_has_a_section():
    """Lv2〜Lv22 は節の見出しに段階名が出ていること。

    Lv1 だけは例外で、5.1〜5.4（`main` 単体では取れない理由と `scanf` の罠）がまとめて受け持つ。
    """
    titles = " / ".join(title for _, title in _chapter5_headings(README.read_text()))
    missing = [
        key
        for key in LEVELS
        if key != "Lv1" and not re.search(rf"\b{key}\b", titles)
    ]
    assert not missing, f"第5章に節が無い段階: {missing}（見出し: {titles}）"
