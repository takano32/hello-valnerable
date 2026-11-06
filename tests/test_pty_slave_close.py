#!/usr/bin/python3
"""親が pty の slave を持ち続けると、子の死を master で検知できない。

T38 の再現と回帰。`os.read(master)` は子が終了しても slave が親側に開いたままだと
ブロックしたままになり、`select` も readable を返さない（実測: 子の死後 180 秒待ち）。
`read_for()` は自分のタイムアウトで必ず戻るので、段階の失敗が「遅い」だけに見える。

ここでは段階の実装そのものではなく、仕組みを直接測る。
  1. slave を親でも閉じる → 子の終了で master が readable になり、EOF/EIO が来る
  2. slave を親が持ち続ける → readable にならない（＝検知できない）
  3. levels_x64 の 3 ファイルが Popen 直後に slave を閉じている（構造の回帰）
"""

from __future__ import annotations

import os
import pty
import select
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def _dead_child_on_pty(close_slave_in_parent: bool) -> tuple[int, int, subprocess.Popen]:
    m, s = pty.openpty()
    p = subprocess.Popen(["/bin/true"], stdin=s, stdout=s, stderr=s, close_fds=True)
    if close_slave_in_parent:
        os.close(s)
    p.wait(timeout=10)
    time.sleep(0.2)          # 子の終了が master に伝わるのを待つ
    return m, s, p


def test_closed_slave_makes_child_exit_visible() -> None:
    m, s, p = _dead_child_on_pty(close_slave_in_parent=True)
    try:
        r, _, _ = select.select([m], [], [], 2.0)
        assert r == [m], "slave を閉じたのに master が readable にならない（EOF が来ていない）"
        # 読み出しは b""（EOF）か EIO。どちらでも「もう読む物が無い」と分かる
        try:
            assert os.read(m, 4096) == b""
        except OSError as e:
            assert e.errno == 5, e     # EIO
    finally:
        os.close(m)


def test_open_slave_hides_child_exit() -> None:
    m, s, p = _dead_child_on_pty(close_slave_in_parent=False)
    try:
        r, _, _ = select.select([m], [], [], 0.5)
        assert r == [], "slave を親が持っているのに readable になった（前提が変わった）"
        # read_for 相当（select + read）でも読めないことを確かめる。読み出しはここで
        # import する——module の先頭で levels_x64.common を読むと、その
        # `context.clear(arch="amd64")` が収集時に走って armhf 側の asm を壊す。
        from levels_x64.common import read_for

        assert read_for(m, 0.2) == b""
    finally:
        os.close(m)
        os.close(s)


@pytest.mark.parametrize(
    "rel",
    ["levels_x64/lv05_fmt_leak.py", "levels_x64/lv06_read_leak.py", "levels_x64/lv07_ret2win.py"],
)
def test_level_closes_slave_right_after_popen(rel: str) -> None:
    src = (ROOT / rel).read_text(encoding="utf-8")
    lines = src.splitlines()
    popen = next(i for i, ln in enumerate(lines) if "subprocess.Popen(" in ln)
    rest = lines[popen + 1:]
    # 閉じるのは 1 回だけ（二重 close は EBADF で落ちる）、しかも Popen のすぐ後
    closes = [i for i, ln in enumerate(rest) if "os.close(s)" in ln]
    assert len(closes) == 1, f"os.close(s) が {len(closes)} 回ある"
    assert closes[0] <= 4, "Popen 直後ではなく、後片付けの側で閉じている"
