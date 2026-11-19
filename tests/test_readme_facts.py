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


def run(readme: Path | None = None, *extra: str) -> subprocess.CompletedProcess[str]:
    """`tools/readme_facts.py` を指定 README に対して実行し結果を返す。"""
    cmd = [sys.executable, str(TOOL), *extra]
    if readme is not None:
        cmd += ["--readme", str(readme)]
    return subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)


needs_binary = pytest.mark.skipif(
    not BINARY.exists(), reason="hello_aarch64 が未ビルド（make aarch64 が要る）"
)
needs_all_binaries = pytest.mark.skipif(
    not all((ROOT / b).exists() for b in ("hello_aarch64", "hello_armhf_pivot", "x64/hello_pivot")),
    reason="3アーキが未ビルド（make aarch64 armhf x64 が要る）",
)


@needs_binary
def test_current_readme_matches_binaries() -> None:
    """実 README の実測値がビルド済みバイナリのシンボル・セクションと一致すること。"""
    r = run()
    assert r.returncode == 0, r.stderr
    assert "一致" in r.stdout


@needs_all_binaries
def test_require_all_passes_when_all_arches_built() -> None:
    """3アーキすべてビルド済みなら `--require-all` がスキップ 0 件で PASS すること（T83/T84）。"""
    r = run(None, "--require-all")
    assert r.returncode == 0, r.stderr
    assert "スキップ:" not in r.stdout
    assert "一致" in r.stdout


@needs_all_binaries
def test_detects_wrong_armhf_and_x64_values(tmp_path: Path) -> None:
    """armhf（`.plt` 0x103c4）と x64（`stage=0x4040b0`）の数値ずれを検出できること（T82/T83）。"""
    text = README.read_text(encoding="utf-8")
    copy_armhf = tmp_path / "README_armhf.md"
    old_armhf = "`hello_armhf_pivot` の `.plt` = `0x103c4`"
    assert old_armhf in text
    copy_armhf.write_text(text.replace(old_armhf, "`hello_armhf_pivot` の `.plt` = `0x10354`"), encoding="utf-8")
    r1 = run(copy_armhf, "--arch", "armhf")
    assert r1.returncode == 1
    assert "D.3 Lv21" in r1.stderr

    copy_x64 = tmp_path / "README_x64.md"
    old_x64 = "stage=0x4040b0 vuln=0x401136 middle=0x401167"
    assert old_x64 in text
    copy_x64.write_text(text.replace(old_x64, "stage=0x40dead vuln=0x401136 middle=0x401167"), encoding="utf-8")
    r2 = run(copy_x64, "--arch", "x64")
    assert r2.returncode == 1
    assert "x64 Lv16" in r2.stderr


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
