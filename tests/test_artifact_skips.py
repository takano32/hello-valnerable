"""成果物が要るテストが、ビルド済みなのに skip していないかを見張る。

`make test` はビルドに依存しないので、クリーン clone では **12 件が skip** する
（実測: 283 passed / 12 skipped。手元のビルド済みツリーは 295 → いまは 324 passed / 0 skip）。
CI で skip が出ないのは `warncheck`（`make -B`）が先に走っている偶然で、順序を固定する
テストが無かった。

ここでは「ビルド済みなら skip しない」ことだけを固定する（未ビルドのときは skip する。
その場合は `make test-full` を使う）。
"""
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent

# 成果物を読むテスト（バイナリが無いと skip する）
ARTIFACT_TESTS = (
    "tests/test_readme_facts.py",
    "tests/test_relro_control.py",
    "tests/test_levels_armhf_wiring.py",
    "tests/test_elf_facts.py",
)
BINARIES = ("hello_aarch64", "hello_armhf", "x64/hello")


# 内側の `make test` からこのテストが再び走ると、`make test` → `pytest tests/` →
# このテスト → `make test` … と指数的に増える（未ビルドのツリーで実際に fork bomb になった）。
# 子プロセスにこの目印を渡し、内側では skip して再帰を1段で止める。
INNER_MAKE_ENV = "HELLO_EXPLOIT_INNER_MAKE"


def _built():
    """検査対象の代表バイナリ群がすべてビルド済みか返す。"""
    return all((ROOT / b).exists() for b in BINARIES)


def _inner_make():
    """内側の `make test` 再帰実行中かどうかを環境変数で判定する。"""
    return os.environ.get(INNER_MAKE_ENV) == "1"


@pytest.mark.skipif(not _built(), reason="未ビルド（make aarch64 armhf x64 で有効）")
def test_no_skips_when_built():
    """ビルド済みなら、成果物が要るテストは 1 件も skip しない。"""
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", *ARTIFACT_TESTS],
                       cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout[-2000:] + r.stderr[-500:]
    m = re.search(r"(\d+) skipped", r.stdout)
    assert m is None, f"ビルド済みなのに skip している: {r.stdout.strip().splitlines()[-1]}"


@pytest.mark.skipif(_built() or _inner_make(),
                    reason="ビルド済み、または内側の make test から呼ばれた")
def test_unbuilt_tree_is_reported():
    """未ビルドなら、`make test` が「成果物が無い」と名指しすること（黙って縮めない）。"""
    r = subprocess.run(["make", "test", "PYTEST_FLAGS="], cwd=ROOT, capture_output=True, text=True,
                       env={**os.environ, INNER_MAKE_ENV: "1",
                            "PYTEST_ADDOPTS": "-k test_unbuilt_tree_is_reported"})
    assert "成果物が無いので一部のテストが skip する" in (r.stdout + r.stderr)
