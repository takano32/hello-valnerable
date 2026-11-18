#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""`levels_aarch64/` の配線が壊れていないかだけを見る（中身は verify.sh の仕事）。

両アーキで同じ形（キーは表示名・1段階1モジュール・`run()`）を保つための門番。
"""
import pytest

from levels_aarch64 import LEVELS, load, marker, normalize, run_level

KEYS = {"mod", "binary", "aslr", "expect", "marker", "desc"}
ORDER = sorted(LEVELS, key=lambda k: int(k[2:]))


def test_all_levels_registered():
    assert ORDER == [f"Lv{i}" for i in range(1, 24)]


def test_each_entry_is_complete():
    for key, e in LEVELS.items():
        # `flaky`（確率要素のある段階の回数）は任意。台帳が正で、verify が読む（T55）
        assert set(e) - {"flaky"} == KEYS, key
        if "flaky" in e:
            assert e["flaky"] in (3, 10), key
        assert e["mod"].startswith("lv"), key
        assert e["binary"].startswith("hello_aarch64"), key
        assert isinstance(e["aslr"], bool), key
        # 4 鍵は必須。それ以外（Lv22 の fortify_source など）も許す
        assert {"relro", "canary", "nx", "pie"} <= set(e["expect"]), key
        assert e["desc"], key


def test_markers_are_documented():
    """全段階に marker があり、verify はこれを出力で確認して PASS/FAIL を決める。

    以前は Lv4/Lv8/Lv9/Lv13（攻撃が通らないことが成功の段階）だけ marker が None で、
    判定が終了コード任せだった。verify.sh をマーカー判定にしたので全部埋めてある。
    """
    missing = [k for k, e in LEVELS.items() if not (e.get("marker") or "").strip()]
    assert missing == [], f"marker が無い段階: {missing}"
    for key, e in LEVELS.items():
        assert isinstance(e["marker"], str), key


@pytest.mark.parametrize("key", ORDER)
def test_module_exists_and_exposes_run(key):
    mod = load(key)
    assert mod.__name__ == f"levels_aarch64.{LEVELS[key]['mod']}"
    assert callable(getattr(mod, "run", None))


def test_normalize_accepts_int_and_str():
    assert normalize(12) == normalize("12") == normalize("Lv12") == "Lv12"


def test_marker_matches_registry():
    for key in LEVELS:
        assert marker(key) == LEVELS[key]["marker"]


def test_unknown_level_is_rejected():
    with pytest.raises(KeyError):
        load("Lv99")


def test_cli_exposes_main():
    import exploit_aarch64 as cli

    assert hasattr(cli, "main")
    assert callable(run_level)
