"""`tools/readme_facts.py` が「ずれ」を実際に検出できることを確かめる。

数値を照合する側が壊れると、README が古いまま緑になる。ここでは
(1) 現状の README が通ること、(2) 数値を 1 つ書き換えたら落ちること、
(3) 記述ごと消したら落ちること を見る。
バイナリが未ビルドなら照合そのものができないので、そのときは丸ごとスキップする。
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
TOOL = ROOT / "tools" / "readme_facts.py"
README = ROOT / "README.md"
BINARY = ROOT / "hello_aarch64"


def run(readme: Path | None = None) -> subprocess.CompletedProcess[str]:
    """`tools/readme_facts.py` を指定 README に対して実行し結果を返す。"""
    cmd = [sys.executable, str(TOOL)]
    if readme is not None:
        cmd += ["--readme", str(readme)]
    return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)


needs_binary = pytest.mark.skipif(
    not BINARY.exists(), reason="hello_aarch64 が未ビルド（make aarch64 が要る）"
)


@needs_binary
def test_current_readme_matches_binaries() -> None:
    """実 README の実測値がビルド済みバイナリのシンボル・セクションと一致すること。"""
    r = run()
    assert r.returncode == 0, r.stderr
    assert "一致" in r.stdout


@needs_binary
def test_detects_wrong_value(tmp_path: Path) -> None:
    """README 中の数値（5.21 stage アドレス）がずれると exit 1 で検出すること。"""
    copy = tmp_path / "README.md"
    text = README.read_text(encoding="utf-8")
    old = "stage = 0x4204c0"
    assert old in text, "照合対象の文字列が README に無い（記述を変えたらこのテストも直す）"
    copy.write_text(text.replace(old, "stage = 0xdeadbe"), encoding="utf-8")
    r = run(copy)
    assert r.returncode == 1
    assert "5.21" in r.stderr


@needs_binary
def test_detects_missing_claim(tmp_path: Path) -> None:
    """README から 5.16 ガジェット列の記載が消えると exit 1 で検出すること。"""
    copy = tmp_path / "README.md"
    text = README.read_text(encoding="utf-8")
    old = "ガジェット 0x400790 0x4007a0 0x4007a8 0x4007b0 0x4007b8"
    assert old in text, "照合対象の文字列が README に無い（記述を変えたらこのテストも直す）"
    copy.write_text(text.replace(old, "ガジェットは先頭から順に並ぶ"), encoding="utf-8")
    r = run(copy)
    assert r.returncode == 1
    assert "5.16" in r.stderr
