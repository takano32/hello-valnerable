# -*- coding: utf-8 -*-
"""README の段階数チェック（tools/check_readme.py）が効いているか。

数字の食い違いは実際に何度も出た（aarch64 が 20 のまま、x64 の PASS が 16 のまま、
armhf の「Lv1〜Lv3 を移植」が 15 段階になっても残っていた）ので、
「検出できること」自体をテストで固定する。
"""
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))

import check_readme  # noqa: E402


def test_real_readme_has_no_mismatch():
    src = open(os.path.join(ROOT, "README.md"), encoding="utf-8").read()
    assert check_readme.check_stage_counts(src) == []


@pytest.mark.parametrize("text", [
    "第5章に Lv1〜Lv20 を置いています。",          # aarch64 は 22
    "**AArch64（ネイティブ）**: Lv1〜Lv21 の21段階が ALL PASS。",
    "**Lv1〜Lv3 を移植してある**（`levels_armhf/`）。",  # armhf は 15
])
def test_detects_stale_counts(text):
    assert check_readme.check_stage_counts(text), f"古い段階数を検出できていない: {text}"


@pytest.mark.parametrize("text", [
    "実測は **20 段階 PASS + SKIP 1**（SKIP は Lv14 の SROP）",   # aarch64 は 22
    "逆向き（aarch64 を x86_64 ホストで）は 20/21（SKIP 1）。",     # 分母は 22
    "clean build してから 13 段階を順に実行し",                     # aarch64 は 22
    "3アーキの全58段階を1枚の表で見る",                              # 合計は 62
    "$ exploit_armhf.py --all  # armhf の16段階をまとめて",          # armhf は 20
])
def test_detects_stale_pass_counts(text):
    assert check_readme.check_stage_counts(text), f"古い段階数を検出できていない: {text}"


def test_detects_only_one_stage_claim():
    # 「いまは Lv1 だけ」は段階数を名乗っている（実数は 16）
    assert check_readme.check_stage_counts("`levels_armhf/` … armhf の段階（いまは Lv1 だけ）。")


def test_ignores_partial_mentions():
    # 「Lv1〜Lv6 と番外」のような部分的な言及は段階数の主張ではない
    text = "Lv1〜Lv6 と番外（ret2win / safe / global）は x86_64 と同じ並びです。"
    assert check_readme.check_stage_counts(text) == []
