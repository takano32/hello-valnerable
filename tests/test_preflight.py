"""`preflight()` が「確認できない」を「合格」にしないこと（T65）。

`preflight` は段階を実行する前に、ビルドの緩和策を `checksec` で測って台帳の `expect` と
突き合わせる。ここが fail-open（checksec が無い／出力が読めないと `True`）だと、
台帳の 21段階 × 5キー が丸ごと無検査のまま「PASS」になる。

実バイナリで1回呼び、値の食い違い・不在・checksec 不在の3方向を固定する。
"""
import importlib
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

pytest.importorskip("pwn")

EXPECT = {"relro": "partial", "canary": "yes", "nx": "yes", "pie": "yes"}

# x64 の `preflight` は名前を受けて `binary()` で x64/ に解決する。
# aarch64 は**パスそのもの**を受ける（`preflight("./hello_aarch64_idx", expect)`）。
CASES = [
    ("levels_x64", "hello_idx", EXPECT, "x64/hello_idx"),
    ("levels_aarch64", "./hello_aarch64_idx", EXPECT, "hello_aarch64_idx"),
]


def _mod(pkg):
    """テスト対象の `<pkg>.common` モジュールを返す。"""
    return importlib.import_module(pkg + ".common")


@pytest.mark.parametrize("pkg,binary,expect,prefix", CASES)
def test_preflight_passes_on_a_real_binary(pkg, binary, expect, prefix):
    """実バイナリで1回は通ること（テストが「常に False」に degenerated していないこと）。"""
    if not (ROOT / prefix).exists():
        pytest.skip(f"{prefix}{binary} が未ビルド")
    if not shutil.which("checksec"):
        pytest.skip("checksec が無い")
    assert _mod(pkg).preflight(binary, expect) is True


@pytest.mark.parametrize("pkg,binary,expect,prefix", CASES)
def test_preflight_fails_on_wrong_expect(pkg, binary, expect, prefix):
    """期待値を1つ変えたら False（突き合わせが実際に効いていること）。"""
    if not (ROOT / prefix).exists():
        pytest.skip(f"{prefix} が未ビルド")
    if not shutil.which("checksec"):
        pytest.skip("checksec が無い")
    wrong = dict(expect, pie="no" if expect["pie"] == "yes" else "yes")
    assert _mod(pkg).preflight(binary, wrong) is False


@pytest.mark.parametrize("pkg,binary,expect,prefix", CASES)
def test_preflight_fails_without_checksec(pkg, binary, expect, prefix, monkeypatch):
    """checksec が無い環境では **False**（以前は True で「確認できなかった」を合格にしていた）。"""
    if not (ROOT / prefix).exists():
        pytest.skip(f"{prefix} が未ビルド")
    mod = _mod(pkg)
    real = subprocess.run

    def fake_run(cmd, *a, **kw):
        """`checksec` 呼び出しだけを `FileNotFoundError` に差し替えるスタブ。"""
        if cmd and cmd[0] == "checksec":
            raise FileNotFoundError("checksec")
        return real(cmd, *a, **kw)

    monkeypatch.setattr(mod.subprocess, "run", fake_run)
    assert mod.preflight(binary, expect) is False


@pytest.mark.parametrize("pkg,binary,expect,prefix", CASES)
def test_preflight_fails_on_missing_binary(pkg, binary, expect, prefix, monkeypatch):
    """バイナリが無いときも False（`checksec` が「ファイルが無い」で失敗する経路）。"""
    mod = _mod(pkg)
    if hasattr(mod, "binary"):          # x64 は名前 → パスに解決する
        monkeypatch.setattr(mod, "binary", lambda name: "/nonexistent/" + name)
        assert mod.preflight(binary, expect) is False
    else:                               # aarch64 はパスをそのまま受ける
        assert mod.preflight("/nonexistent/" + binary, expect) is False
