"""README の段階数チェック（tools/check_readme.py）が効いているか。

数字の食い違いは実際に何度も出た（aarch64 が 20 のまま、x64 の PASS が 16 のまま、
armhf の「Lv1〜Lv3 を移植」が 15 段階になっても残っていた）ので、
「検出できること」自体をテストで固定する。
"""
import os
from pathlib import Path

import check_readme
import pytest
from doc_files import read_all_docs

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_real_readme_has_no_mismatch():
    """実ドキュメント（README + docs/*.md）の段階数表記と registry の一致を検証する。"""
    src = read_all_docs(Path(ROOT))
    assert check_readme.check_stage_counts(src) == []


@pytest.mark.parametrize("text", [
    "第5章に Lv1〜Lv20 を置いています。",          # aarch64 は 22
    "**AArch64（ネイティブ）**: Lv1〜Lv21 の21段階が ALL PASS。",
    "**Lv1〜Lv3 を移植してある**（`levels_armhf/`）。",  # armhf は 15
])
def test_detects_stale_counts(text):
    """古い `Lv1〜LvN` や段階総数の記述を検出できること。"""
    assert check_readme.check_stage_counts(text), f"古い段階数を検出できていない: {text}"


@pytest.mark.parametrize("text", [
    "実測は **20 段階 PASS + SKIP 1**（SKIP は Lv14 の SROP）",   # aarch64 は 22
    "逆向き（aarch64 を x86_64 ホストで）は 20/21（SKIP 1）。",     # 分母は 22
    "clean build してから 13 段階を順に実行し",                     # aarch64 は 22
    "3アーキの全58段階を1枚の表で見る",                              # 合計は 62
    "$ exploit_armhf.py --all  # armhf の16段階をまとめて",          # armhf は 20
])
def test_detects_stale_pass_counts(text):
    """PASS+SKIP 合計や分母・合計段階数のずれを検出できること。"""
    assert check_readme.check_stage_counts(text), f"古い段階数を検出できていない: {text}"


def test_detects_only_one_stage_claim():
    """`いまは Lv1 だけ` のような単一段階主張の誤記も検出できること。"""
    # 「いまは Lv1 だけ」は段階数を名乗っている（実数は 16）
    assert check_readme.check_stage_counts("`levels_armhf/` … armhf の段階（いまは Lv1 だけ）。")


def test_ignores_partial_mentions():
    """部分的な解説言及（Lv1〜Lv6 と番外など）は誤検出しないこと。"""
    # 「Lv1〜Lv6 と番外」のような部分的な言及は段階数の主張ではない
    text = "Lv1〜Lv6 と番外（ret2win / safe / global）は x86_64 と同じ並びです。"
    assert check_readme.check_stage_counts(text) == []
