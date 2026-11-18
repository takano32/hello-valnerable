"""Full RELRO の対照が「本当に GOT を読み取り専用にしている」かを静的に確かめる。

armhf の Lv15 は部分 RELRO の題材で GOT を `%hn` で書き換える。同じペイロードを Full RELRO 版
（`hello_armhf_fmt_full`）に撃つ対照は、PIE でベースが違うため実行では組めない。
代わりに「Full RELRO 版では .got が PT_GNU_RELRO の範囲に入っている（＝書き込み不可）」ことを
readelf で確かめる。バイナリが無い環境では skip する（`make armhf` が前提）。
"""
import pathlib
import re
import shutil
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
READELF = shutil.which("arm-linux-gnueabihf-readelf") or shutil.which("readelf") or "arm-linux-gnueabihf-readelf"


def _run(*args):
    """readelf を呼び出して標準出力を返す。"""
    return subprocess.run([READELF, *args], capture_output=True, text=True, check=True).stdout


def _relro_range(binary):
    """ELF の PT_GNU_RELRO セグメント範囲 `(start, end)` を返す。"""
    out = _run("-lW", str(binary))
    for line in out.splitlines():
        if line.strip().startswith("GNU_RELRO"):
            f = line.split()
            vaddr, memsz = int(f[3], 16), int(f[5], 16)
            return vaddr, vaddr + memsz
    return None


def _got_range(binary):
    """ELF の `.got` セクション範囲 `(start, end)` を返す。"""
    out = _run("-SW", str(binary))
    m = re.search(r"\[\s*\d+\]\s+\.got\s+\S+\s+([0-9a-f]+)\s+[0-9a-f]+\s+([0-9a-f]+)", out)
    assert m, ".got セクションが見つからない"
    start, size = int(m.group(1), 16), int(m.group(2), 16)
    return start, start + size


def _check(name, covered: bool):
    """`.got` が `PT_GNU_RELRO` に覆われているかを `covered` 期待値と照合する。"""
    binary = ROOT / name
    if not binary.exists():
        pytest.skip(f"{name} が無い（make armhf で作る）")
    relro = _relro_range(binary)
    assert relro, f"{name} に PT_GNU_RELRO が無い"
    got = _got_range(binary)
    inside = relro[0] <= got[0] and got[1] <= relro[1]
    assert inside is covered, (
        f"{name}: .got {got[0]:#x}-{got[1]:#x} / RELRO {relro[0]:#x}-{relro[1]:#x} "
        f"→ GOT が読み取り専用か = {inside}（期待 {covered}）"
    )


def test_partial_relro_leaves_got_writable():
    """.got が RELRO の外にあるので、`%hn` で書ける（Lv15 の前提）。"""
    _check("hello_armhf_fmt_lazy", covered=False)


def test_full_relro_makes_got_read_only():
    """Full RELRO 版では .got が RELRO の中に入り、GOT 書き換えが成立しない。"""
    _check("hello_armhf_fmt_full", covered=True)
