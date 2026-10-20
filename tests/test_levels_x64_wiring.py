#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""`levels_x64/` の配線が壊れていないかだけを見る（中身は verify_x64.sh の仕事）。"""
import importlib

import pytest

import levels_x64
from levels_x64 import LEVELS, ORDER, marker


def test_order_covers_every_level():
    assert sorted(ORDER) == sorted(LEVELS)


def test_every_entry_is_triplet_and_marker_is_unique():
    markers = set()
    for name in ORDER:
        mod, mark, desc = LEVELS[name]
        assert mod and mark and desc, name
        assert marker(name) == mark
        markers.add(mark)
    # マーカーが重複すると「別の段階の出力」で偽陽性になる
    assert len(markers) == len(LEVELS)


def test_modules_exist_and_expose_run():
    for name in ORDER:
        mod = importlib.import_module(f"levels_x64.{LEVELS[name][0]}")
        assert callable(getattr(mod, "run", None)), name


def test_unknown_level_is_rejected():
    with pytest.raises(KeyError):
        levels_x64.load("Lv999")


def test_cli_exposes_the_same_levels():
    import exploit_x64 as cli

    assert hasattr(cli, "main")
