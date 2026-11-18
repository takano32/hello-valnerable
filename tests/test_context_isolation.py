"""`levels_*.common` の import が pwntools のグローバル `context` を書き換えないこと。

以前は `levels_x64/common.py` が import 時に `context.clear(arch="amd64")` を、
`levels_aarch64/common.py` が `context.arch = "aarch64"` を実行していた。同じ
プロセスで両方を import すると**最後に import した方のアセンブラ**が残り、
import 順によって `no such instruction: 'svc'` になる（テストの実行順で実際に踏んだ）。

いまはアセンブルする側が `with context.local(arch=…)` で囲む。ここでは
「import がグローバルを汚さない」ことと「汚れていても armhf のシェルコードが組める」
ことを固定する。
"""
import importlib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

pytest.importorskip("pwn")
from pwn import context  # noqa: E402


@pytest.fixture(autouse=True)
def _restore_context():
    """テストがグローバルを汚しても後続に影響しないように。"""
    before = context.arch
    yield
    context.arch = before


@pytest.mark.parametrize("mod", ["levels_x64.common", "levels_aarch64.common",
                                 "levels_armhf.common"])
def test_import_does_not_change_global_arch(mod):
    """common の import 前後で pwntools グローバル context.arch が変わらないこと。"""
    before = context.arch
    importlib.import_module(mod)
    assert context.arch == before, f"{mod} の import がグローバルの arch を書き換えている"


def test_arm_shellcode_after_other_arch_imports():
    """x64 / aarch64 を先に import しても、armhf のシェルコードが組めること。

    これが昔の壊れ方（`no such instruction: 'svc'`）そのもの。
    """
    importlib.import_module("levels_x64.common")
    importlib.import_module("levels_aarch64.common")
    armhf = importlib.import_module("levels_armhf.common")
    sc = armhf.shellcode()
    assert isinstance(sc, bytes) and sc, "armhf のシェルコードが空"
    # `mov r0, #7` + `svc #0`（exit(7)）が入っている（アセンブラが arm だった証拠）
    assert b"\x07\x00\xa0\xe3" in sc and b"\x00\x00\x00\xef" in sc


def test_global_arch_still_clean_after_all_imports():
    """3 アーキすべての common を import しても context.arch が不変であること。"""
    for mod in ("levels_x64.common", "levels_aarch64.common", "levels_armhf.common"):
        importlib.import_module(mod)
    before = context.arch
    importlib.import_module("levels_armhf.common")
    assert context.arch == before


# --- 段階を走らせる直前に arch を固定していること（import 順に依らない）
@pytest.mark.parametrize("pkg,arch", [("levels_x64", "amd64"), ("levels_aarch64", "aarch64"),
                                      ("levels_armhf", "arm")])
def test_run_level_fixes_arch_before_running(pkg, arch, monkeypatch):
    """`run_level()` が段階を走らせる前にグローバルの arch を自分のアーキに固定する。

    固定しないと、同じプロセスで別アーキを import した順に語長が変わり、
    `flat()` が 4 バイトで詰めたり `ROP()` が `pack(): number does not fit` で落ちる。
    """
    mod = importlib.import_module(pkg)
    seen = {}

    class Fake:
        """run() 呼び出し時の context.arch を記録するダミー段階。"""

        def run(self):
            """実行時点の context.arch を保存して True を返す。"""
            seen["arch"] = context.arch
            return True

    monkeypatch.setattr(mod, "load", lambda level: Fake())
    assert mod.run_level("Lv1") is True
    assert seen["arch"] == arch, f"{pkg}: 走らせる直前の arch が {seen['arch']}"


def _fake_runner(seen: dict):
    """run() 実行時の context.arch を `seen` に記録するダミー段階を返す。"""

    class Fake:
        """context.arch 観測用の最小スタブ。"""

        def run(self):
            """実行時点の context.arch を記録して True を返す。"""
            seen["arch"] = context.arch
            return True

    return Fake()


def test_arch_alternates_correctly_in_one_process(monkeypatch):
    """3アーキを1プロセスで交互に回しても、それぞれ正しい arch で走ること。"""
    seq = [("levels_x64", "amd64"), ("levels_aarch64", "aarch64"),
           ("levels_armhf", "arm"), ("levels_x64", "amd64")]
    for pkg, arch in seq:
        mod = importlib.import_module(pkg)
        seen = {}
        monkeypatch.setattr(mod, "load", lambda level, _seen=seen: _fake_runner(_seen))
        mod.run_level("Lv1")
        assert seen["arch"] == arch, f"{pkg}: {seen['arch']} != {arch}"
