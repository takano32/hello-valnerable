#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""`levels_x64/` の配線が壊れていないかだけを見る（中身は verify_x64.sh の仕事）。

aarch64 側（`tests/test_levels_wiring.py`）と同じ形を保つための門番。
"""
import pytest

from levels_x64 import LEVELS, ORDER, load, marker, normalize, run_level

KEYS = {"mod", "binary", "aslr", "expect", "marker", "desc"}


def test_order_covers_every_level():
    assert sorted(ORDER) == sorted(LEVELS)


def test_each_entry_is_complete():
    for key, e in LEVELS.items():
        # 台帳の必須キー + 任意の skip（この環境では実演できない段階だけが持つ）
        # `flaky`（確率要素のある段階の回数）は任意。台帳が正で、verify が読む（T55）
        assert set(e) - {"skip", "flaky"} == KEYS, key
        if "flaky" in e:
            assert e["flaky"] in (3, 10), key
        if "skip" in e:
            assert isinstance(e["skip"], str) and len(e["skip"]) > 10, key
        assert e["binary"], key
        assert e["desc"], key
        assert e["marker"], key
        # aarch64 側と同じく、起動前の checksec 照合に使う前提が埋まっていること
        assert isinstance(e["aslr"], bool), key
        # 4 鍵は必須。それ以外（Lv22 の fortify_source など）も許す
        assert {"relro", "canary", "nx", "pie"} <= set(e["expect"]), key


def test_marker_is_unique():
    marks = [e["marker"] for e in LEVELS.values()]
    # 同じマーカーを2段階で使うと、片方の出力で他方の判定が通ってしまう
    assert len(marks) == len(set(marks))


def test_module_naming_rule():
    """`lvNN_<slug>`（番号を持たない段階は `srop_<slug>`）。"""
    for key, e in LEVELS.items():
        assert e["mod"] == e["mod"].lower(), key
        assert e["mod"].startswith(("lv", "srop")), key


@pytest.mark.parametrize("key", ORDER)
def test_module_exists_and_exposes_run(key):
    mod = load(key)
    assert mod.__name__ == f"levels_x64.{LEVELS[key]['mod']}"
    assert callable(getattr(mod, "run", None))


def test_normalize_accepts_int_and_str():
    assert normalize(15) == normalize("15") == normalize("Lv15") == "Lv15"


def test_marker_matches_registry():
    for key in LEVELS:
        assert marker(key) == LEVELS[key]["marker"]


def test_unknown_level_is_rejected():
    with pytest.raises(KeyError):
        load("Lv999")


def test_cli_exposes_main():
    import exploit_x64 as cli

    assert hasattr(cli, "main")
    assert callable(run_level)
