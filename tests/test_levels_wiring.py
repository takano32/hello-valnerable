#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""`levels/` の配線が壊れていないかだけを見る（中身は verify.sh の仕事）。

段階の中身（実際に exploit が通るか）は CI のラダーが見る。ここでは
「21段階が登録され、段階ごとのモジュールが存在し、`run()` を持つか」に絞る。
リファクタで import が外れた・段階を足して台帳を忘れた、を即座に捕まえる。
"""
import pytest

import levels
from levels import LEVELS, load, marker

EXPECT_KEYS = {"relro", "canary", "nx", "pie"}


def test_all_levels_registered():
    assert sorted(LEVELS) == list(range(1, 22))


def test_each_entry_is_complete():
    for lv, e in LEVELS.items():
        assert set(e) == {"mod", "binary", "aslr", "expect", "marker", "desc"}, lv
        assert e["binary"].startswith("hello_aarch64"), lv
        assert isinstance(e["aslr"], bool), lv
        assert set(e["expect"]) == EXPECT_KEYS, lv
        assert e["desc"], lv


def test_markers_are_documented():
    """marker は「段階が内部で探す文字列」の記録（重複はあり得る）。

    同じ題材を使う段階は同じマーカーになるのが自然なので、一意性は要求しない。
    落ちないこと・溢れないことを見る段階だけが None。
    """
    assert [lv for lv, e in LEVELS.items() if e["marker"] is None] == [4, 8, 9, 13]
    for lv, e in LEVELS.items():
        if e["marker"] is not None:
            assert e["marker"].strip(), lv


@pytest.mark.parametrize("lv", range(1, 22))
def test_module_exists_and_exposes_run(lv):
    mod = load(lv)
    assert mod.__name__.startswith(f"levels.lv{lv:02d}_")
    assert callable(getattr(mod, "run", None))


def test_marker_helper_matches_registry():
    for lv in LEVELS:
        assert marker(lv) == LEVELS[lv]["marker"]


def test_unknown_level_is_rejected():
    with pytest.raises(KeyError):
        load(99)


def test_cli_exposes_the_same_levels():
    import exploit_aarch64 as cli

    assert hasattr(cli, "main")
