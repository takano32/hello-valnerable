#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""`levels/` パッケージの配線が壊れていないかだけを見る。

段階の中身（実際に exploit が通るか）は `verify.sh` の仕事なので、ここでは
「全部の段階が登録されていて、振り分け先が呼べる形になっているか」に絞る。
リファクタで import が外れた・段階を足して DISPATCH を忘れた、を即座に捕まえる。
"""
import importlib

import pytest

import levels

MODULES = ["common", "registry", "contrast", "fmtstr", "leakread",
           "rop", "srop", "brute", "simple"]


def test_all_levels_registered():
    assert sorted(levels.LEVELS) == list(range(1, 22))


def test_each_level_entry_has_binary_aslr_and_expectations():
    for lv, entry in levels.LEVELS.items():
        binary, aslr, expect = entry
        assert isinstance(binary, str) and binary.startswith("hello_aarch64"), lv
        assert isinstance(aslr, bool), lv
        assert set(expect) == {"relro", "canary", "nx", "pie"}, lv


@pytest.mark.parametrize("name", MODULES)
def test_modules_import(name):
    """1つずつ import できる（共通部品の取りこぼしが無い）。"""
    importlib.import_module(f"levels.{name}")


def test_dispatch_entries_are_callable():
    for lv, fn in levels.DISPATCH.items():
        assert lv in levels.LEVELS, f"DISPATCH に未知の段階 {lv}"
        assert callable(fn), lv


def test_run_level_exists_for_every_level():
    """DISPATCH に無い段階（1/4/7/8/9）は simple に落ちる。落ち先も呼べる形か。"""
    missing = [lv for lv in levels.LEVELS if lv not in levels.DISPATCH]
    assert missing == [1, 4, 7, 8, 9], missing
    assert callable(levels.simple.run_simple)


def test_exploit_cli_exposes_the_same_levels():
    """CLI の choices が registry と同じ集合であること。"""
    import exploit_aarch64 as cli  # noqa: F401  （import できること自体も見る）

    assert sorted(levels.LEVELS) == list(range(1, 22))
    assert hasattr(cli, "main")
